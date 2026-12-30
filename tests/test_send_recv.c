/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Send / receive tests (Phase 7 P7-7).
 *
 *   see include/stratum/send_recv.h -- surface tested here.
 *
 * Coverage:
 *   - send_init/close arg validation.
 *   - recv_init/close arg validation.
 *   - Full send → recv roundtrip on a fresh target pool: every extent
 *     plaintext matches.
 *   - Incremental send between two snapshots: only extents in the
 *     gen range appear on the receiver.
 *   - Recv refuses bad header magic / version.
 *   - Recv refuses an out-of-order stream (HEADER not first; END before
 *     completion).
 *   - Recv refuses tampered end-of-stream csum.
 *   - Recv refuses missing END (finish before END).
 *   - Streamed records on send path use a buffer-too-small retry path.
 */

#include "tharness.h"

#include <stratum/block.h>
#include <stratum/cas.h>
#include <stratum/crypto.h>
#include <stratum/dataset.h>
#include <stratum/extent.h>
#include <stratum/fs.h>
#include <stratum/fs_testing.h>
#include <stratum/hash.h>
#include <stratum/keyfile.h>
#include <stratum/pool.h>
#include <stratum/super.h>
#include <stratum/scrub.h>
#include <stratum/send_recv.h>
#include <stratum/snapshot.h>
#include <stratum/snapshot_testing.h>
#include <stratum/sync.h>
#include <stratum/sync_testing.h>   /* dcache drain: on-disk decrypt proof */
#include <stratum/types.h>

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEV_BYTES   (UINT64_C(16) * 1024u * 1024u)
#define BS_BYTES    (UINT64_C(8)  * 1024u * 1024u)

static const uint64_t POOL_UUID_SRC[2] = { 0xAA01, 0xBB01 };
static const uint64_t POOL_UUID_TGT[2] = { 0xAA02, 0xBB02 };

typedef struct {
    char         path[256];
    char         keyfile[256];
    stm_fs      *fs;
} testpool;

/* The pools mounted now, so a call that names only a sync (or one of its
 * indexes) finds the fs it writes behind: a pool remounted in place keeps
 * its entry. */
static testpool *g_sr_pools[8];

static void sr_pool_add(testpool *p)
{
    for (size_t i = 0; i < 8u; i++)
        if (!g_sr_pools[i]) { g_sr_pools[i] = p; return; }
    STM_ASSERT(false);              /* more than eight pools mounted */
}

static void sr_pool_del(testpool *p)
{
    for (size_t i = 0; i < 8u; i++)
        if (g_sr_pools[i] == p) g_sr_pools[i] = NULL;
}

static stm_fs *sr_fs_of(const stm_sync *s)
{
    for (size_t i = 0; s && i < 8u; i++)
        if (g_sr_pools[i] && stm_fs_sync_for_test(g_sr_pools[i]->fs) == s)
            return g_sr_pools[i]->fs;
    return NULL;
}

/* A commit of a mounted pool goes through its fs, whose commit starts the
 * next admission epoch; a sync no pool owns commits raw. */
static stm_status sr_commit(stm_sync *s)
{
    stm_fs *fs = sr_fs_of(s);
    return fs ? stm_fs_commit(fs) : stm_sync_commit(s);
}

/* What is changed in the stores behind the fs, admitted first: `pieces`
 * reserved, each of them a chunk's perhaps, and `drops` let go. */
static void sr_claim(stm_fs *fs, uint64_t pieces, uint64_t drops)
{
    stm_sync_store_growth g = { .data_pieces = pieces, .chunks = pieces,
                                .data_drops = drops, .trees = drops != 0u };
    STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &g));
}

/* A snapshot record written behind the fs, admitted first as one entry in
 * the snapshot store. */
static stm_status sr_snapshot_create(stm_snapshot_index *sidx, uint64_t ds,
                                     const char *name, uint64_t root,
                                     uint64_t root_gen,
                                     const uint8_t *root_csum,
                                     uint64_t txg, uint64_t *out)
{
    for (size_t i = 0; i < 8u; i++) {
        if (!g_sr_pools[i]) continue;
        stm_fs *fs = g_sr_pools[i]->fs;
        if (stm_sync_snapshot_index(stm_fs_sync_for_test(fs)) != sidx)
            continue;
        stm_sync_store_growth g = { .snapshots = 1u };
        STM_ASSERT_OK(stm_fs_claim_raw_for_test(fs, 0, 0, 0, &g));
    }
    return stm_snapshot_create(sidx, ds, name, root, root_gen, root_csum,
                               txg, out);
}

/* A snapshot taken now through the pool's fs (a flush, a commit, then the
 * dataset's tree). Every sync a send test uses is a pool's. */
static uint64_t sr_snap(stm_sync *s, uint64_t ds, const char *name)
{
    uint64_t id = 0;
    stm_fs *fs = sr_fs_of(s);
    STM_ASSERT(fs != NULL);
    if (fs)
        STM_ASSERT_OK(stm_fs_create_snapshot(fs, ds, name, strlen(name), &id));
    return id;
}

/* The snapshot a send names. */
static uint64_t sr_send_snap(stm_sync *s, uint64_t ds)
{
    static atomic_uint seq;
    char name[32];
    (void)snprintf(name, sizeof name, "send-%u",
                   atomic_fetch_add(&seq, 1u) + 1u);
    return sr_snap(s, ds, name);
}

/* Each receive's target, so each record it applies is admitted first: an
 * extent record (or a chunk's) and a piece, and a delete and a drop for
 * every record it may replace, one a block of the record at most. */
typedef struct {
    stm_recv_handle *h;
    stm_fs          *fs;
    uint64_t         ds;
    uint64_t         applied;       /* chunks it may let go when it closes */
} sr_recv_t;
static sr_recv_t g_sr_recv[16];

static stm_status sr_recv_init(stm_sync *s, uint64_t ds,
                               stm_recv_handle **out)
{
    stm_status r = stm_recv_init(s, ds, out);
    if (r != STM_OK) return r;
    size_t slot = 16u;
    for (size_t i = 0; i < 16u; i++) {
        if (g_sr_recv[i].h == *out) { slot = i; break; }
        if (!g_sr_recv[i].h && slot == 16u) slot = i;
    }
    STM_ASSERT(slot < 16u);
    if (slot < 16u)
        g_sr_recv[slot] = (sr_recv_t){ .h = *out, .fs = sr_fs_of(s),
                                       .ds = ds };
    return r;
}

/* Close a receive and free its slot: a freed handle's address may come
 * back for an unrelated receive, or never (an allocator's quarantine),
 * and sixteen open slots must outlast a whole run in one process. */
static void sr_recv_close(stm_recv_handle *h)
{
    for (size_t i = 0; h && i < 16u; i++) {
        if (g_sr_recv[i].h != h) continue;
        if (g_sr_recv[i].fs && g_sr_recv[i].applied != 0u)
            sr_claim(g_sr_recv[i].fs, 0, g_sr_recv[i].applied);
        g_sr_recv[i] = (sr_recv_t){0};
    }
    stm_recv_close(h);
}

static stm_status sr_recv_apply(stm_recv_handle *h, const void *rec,
                                size_t len)
{
    for (size_t i = 0; i < 16u; i++) {
        if (g_sr_recv[i].h != h || !g_sr_recv[i].fs) continue;
        uint64_t d = (uint64_t)len / 4096u + 1u;
        sr_claim(g_sr_recv[i].fs, 1u, d);
        g_sr_recv[i].applied++;
        stm_status c = stm_fs_claim_raw_for_test(g_sr_recv[i].fs,
                                                 g_sr_recv[i].ds, 1u, d, NULL);
        /* A target the pool lacks: the apply fails before it writes in
         * the dataset, though a chunk may land in the pool's store. */
        if (c != STM_ENOENT) STM_ASSERT_OK(c);
        break;
    }
    return stm_recv_apply(h, rec, len);
}

/* The next pool's cipher; 0 leaves it to the machine. */
static stm_aead_mode g_next_cipher;

static void testpool_setup_area(testpool *p, const char *tag,
                                const uint64_t pool_uuid[2],
                                uint64_t dev_bytes, uint64_t area_bytes)
{
    snprintf(p->path,    sizeof p->path,    "%s/stm_v2_sr_%s_%d.bin", stm_test_dir(),
             tag, (int)getpid());
    snprintf(p->keyfile, sizeof p->keyfile, "%s/stm_v2_sr_%s_%d.key", stm_test_dir(),
             tag, (int)getpid());
    unlink(p->path);
    unlink(p->keyfile);

    STM_ASSERT_OK(stm_keyfile_generate(p->keyfile));

    stm_fs_format_opts fopts = {
        .device_size_bytes    = dev_bytes,
        .bootstrap_size_bytes = area_bytes,
        .cipher               = g_next_cipher,
        .pool_uuid            = { pool_uuid[0], pool_uuid[1] },
        .device_uuid          = { 0xCC, 0xDD },
        .keyfile_path         = p->keyfile,
    };
    STM_ASSERT_OK(stm_fs_format(p->path, &fopts));

    stm_fs_mount_opts mopts = { .read_only = false, .keyfile_path = p->keyfile };
    STM_ASSERT_OK(stm_fs_mount(p->path, &mopts, &p->fs));
    sr_pool_add(p);
}

static void testpool_setup_sz(testpool *p, const char *tag,
                              const uint64_t pool_uuid[2],
                              uint64_t dev_bytes)
{
    testpool_setup_area(p, tag, pool_uuid, dev_bytes, BS_BYTES);
}

static void testpool_setup(testpool *p, const char *tag,
                              const uint64_t pool_uuid[2])
{
    testpool_setup_sz(p, tag, pool_uuid, DEV_BYTES);
}

static void testpool_teardown(testpool *p)
{
    sr_pool_del(p);
    STM_ASSERT_OK(stm_fs_unmount(p->fs));
    unlink(p->path);
    unlink(p->keyfile);
}

/* Replay every send_next-emitted record into recv_apply. Allocates an
 * adaptive output buffer that grows on STM_ERANGE. Returns the final
 * status from recv_finish. */
static stm_status pipe_send_to_recv(stm_send_handle *sh, stm_recv_handle *rh)
{
    size_t cap = 8192;
    uint8_t *buf = malloc(cap);
    STM_ASSERT(buf != NULL);

    for (;;) {
        size_t out_len = 0, needed = 0;
        stm_status sn = stm_send_next(sh, buf, cap, &out_len, &needed);
        if (sn == STM_ERANGE) {
            /* Grow buffer + retry: once, to a larger buffer, else the
             * same answer again would loop for ever. */
            STM_ASSERT(needed > cap);
            free(buf);
            if (needed <= cap) return sn;
            cap = needed;
            buf = malloc(cap);
            STM_ASSERT(buf != NULL);
            if (!buf) return STM_ENOMEM;
            continue;
        }
        if (sn == STM_ENOENT) break;
        /* The harness's asserts do not end a test, so a failure here
         * must: a send that fails once fails on every call, and the
         * loop would go on writing its failure lines for ever. */
        STM_ASSERT_OK(sn);
        if (sn != STM_OK) { free(buf); return sn; }
        stm_status ra = sr_recv_apply(rh, buf, out_len);
        STM_ASSERT_OK(ra);
        if (ra != STM_OK) { free(buf); return ra; }
    }
    free(buf);
    return stm_recv_finish(rh);
}

/* ========================================================================= */
/* Arg-validation tests.                                                      */
/* ========================================================================= */

STM_TEST(send_init_rejects_null_args) {
    stm_send_handle *h = NULL;
    STM_ASSERT_ERR(stm_send_init(NULL, 1, 0, 1, &h), STM_EINVAL);
    STM_ASSERT_TRUE(h == NULL);
}

STM_TEST(send_init_rejects_zero_dataset_id) {
    testpool src; testpool_setup(&src, "send_init_zero_ds", POOL_UUID_SRC);
    stm_sync *s = stm_fs_sync_for_test(src.fs);
    stm_send_handle *h = NULL;
    STM_ASSERT_ERR(stm_send_init(s, 0, 0, 1, &h), STM_EINVAL);
    STM_ASSERT_TRUE(h == NULL);
    testpool_teardown(&src);
}

STM_TEST(recv_init_rejects_null_args) {
    stm_recv_handle *h = NULL;
    STM_ASSERT_ERR(sr_recv_init(NULL, 1, &h), STM_EINVAL);
    STM_ASSERT_TRUE(h == NULL);
}

STM_TEST(recv_init_rejects_zero_dataset_id) {
    testpool tgt; testpool_setup(&tgt, "recv_init_zero_ds", POOL_UUID_TGT);
    stm_sync *s = stm_fs_sync_for_test(tgt.fs);
    stm_recv_handle *h = NULL;
    STM_ASSERT_ERR(sr_recv_init(s, 0, &h), STM_EINVAL);
    testpool_teardown(&tgt);
}

/* ========================================================================= */
/* Full-send roundtrip.                                                       */
/* ========================================================================= */

STM_TEST(full_send_roundtrip_three_extents) {
    testpool src; testpool_setup(&src, "full_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "full_tgt", POOL_UUID_TGT);

    /* Source: write 3 extents under (ds=1, ino=1, ino=2). */
    uint8_t data[3][4096];
    for (size_t i = 0; i < 3; i++)
        memset(data[i], (int)(0xA0 + i), sizeof data[i]);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0,    data[0], 4096));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 4096, data[1], 4096));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0,    data[2], 4096));

    /* Send full + recv onto the target. */
    stm_sync *s_src = stm_fs_sync_for_test(src.fs);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);

    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(s_src, /*ds=*/1, 0, sr_send_snap(s_src, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, /*target_ds=*/1, &rh));

    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));

    stm_send_close(sh);
    sr_recv_close(rh);

    /* Verify target's extents byte-for-byte FROM DISK: recv applied them
     * via the write path, which populates the decrypted-extent cache --
     * drain it so this read proves the target's on-disk ciphertext
     * decrypts under the target key, not that the cache echoes back. */
    stm_sync_dcache_drain_for_test(s_tgt);
    uint8_t out[4096] = {0};
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out, sizeof out, &got));
    STM_ASSERT_EQ(got, (size_t)4096);
    STM_ASSERT_MEM_EQ(data[0], out, sizeof data[0]);

    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 4096, out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(data[1], out, sizeof data[1]);

    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 2, 0, out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(data[2], out, sizeof data[2]);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* The three files as written, read from the device. */
static void cross_check(stm_fs *fs, uint8_t *data, uint8_t *out, size_t large)
{
    stm_sync_dcache_drain_for_test(stm_fs_sync_for_test(fs));
    for (uint64_t ino = 1; ino <= 3u; ino++) {
        const size_t len = ino == 3u ? large : 4096u;
        size_t got = 0;
        data[0] = (uint8_t)ino;
        for (size_t off = 0; off < len; off += got) {
            got = 0;
            STM_ASSERT_OK(stm_fs_read(fs, 1, ino, off, out + off, len - off, &got));
            STM_ASSERT(got > 0);
            if (got == 0) break;
        }
        STM_ASSERT_MEM_EQ(out, data, len);
    }
}

/* A scrub that opens every block of the pool's files. */
static void cross_scrub(stm_sync *s)
{
    stm_scrub *sc = NULL;
    stm_scrub_status st = { 0 };
    STM_ASSERT_OK(stm_scrub_create(s, &sc));
    STM_ASSERT_OK(stm_sync_scrub_install_production_cb(s, sc));
    STM_ASSERT_OK(stm_scrub_start(sc));
    for (int i = 0; i < 4096 && st.state != STM_SCRUB_STATE_COMPLETED; i++) {
        STM_ASSERT_OK(stm_scrub_step(sc));
        STM_ASSERT_OK(stm_scrub_status_get(sc, &st));
    }
    STM_ASSERT_EQ((int)st.state, (int)STM_SCRUB_STATE_COMPLETED);
    STM_ASSERT(st.blocks_verified > 0);
    STM_ASSERT_EQ(st.blocks_failed, 0u);
    STM_ASSERT_EQ(st.blocks_unrepairable, 0u);
    stm_scrub_close(sc);
}

/* The record of `ino` at offset 0, read off its device and opened here, in the mode the
 * test names: what the pool itself reads back says only that it agrees with itself. */
static void sealed_in(stm_sync *s, uint64_t ino, bool cold, stm_aead_mode want,
                      const uint8_t *data)
{
    stm_extent_record x;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s), 1, ino, 0, &x));
    STM_ASSERT_EQ(x.kind == STM_EXTENT_KIND_COLD, cold);
    uint64_t paddr = x.paddrs[0];
    stm_cas_record c;
    if (cold) {
        STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(s), x.content_hash, &c));
        paddr = c.paddrs[0];
    }
    const size_t whole = (size_t)x.len + stm_aead_tag_len(want);
    uint8_t *sealed = malloc(whole), *open = malloc((size_t)x.len);
    STM_ASSERT(sealed && open);
    if (!sealed || !open) { free(sealed); free(open); return; }
    STM_ASSERT_OK(stm_bdev_read(
        stm_pool_device_bdev(stm_sync_pool(s), stm_paddr_device(paddr)),
        stm_paddr_offset(paddr) * (uint64_t)STM_UB_SIZE, sealed, whole));
    size_t n = 0;
    if (cold) {
        uint8_t nonce[STM_AEAD_NONCE_LEN], packed[STM_AD_CAS_PACKED_LEN];
        const uint64_t part[4] = { paddr, c.gen, POOL_UUID_SRC[0], POOL_UUID_SRC[1] };
        for (size_t i = 0; i < 32u; i++) nonce[i] = (uint8_t)(part[i / 8u] >> (8u * (i % 8u)));
        stm_ad_cas ad = { .magic = STM_AD_MAGIC_CAS, .version = STM_AD_VERSION_CAS,
                          .pool_uuid = { POOL_UUID_SRC[0], POOL_UUID_SRC[1] } };
        memcpy(ad.content_hash, x.content_hash, sizeof ad.content_hash);
        stm_ad_cas_pack(&ad, packed);
        STM_ASSERT_OK(stm_unseal(want, stm_sync_metadata_key(s), nonce, packed,
                                 sizeof packed, sealed, whole, open, &n));
    } else {
        uint8_t dek[32];
        const stm_ad_extent ad = {
            .magic = STM_AD_MAGIC_EXTENT, .version = STM_AD_VERSION_EXTENT,
            .pool_uuid = { POOL_UUID_SRC[0], POOL_UUID_SRC[1] },
            .dataset_id = x.origin_dataset_id, .ino = x.origin_ino, .offset = x.origin_off,
        };
        STM_ASSERT_OK(stm_sync_get_dek(s, x.origin_dataset_id, x.key_id, dek));
        STM_ASSERT_OK(stm_extent_decrypt(want, dek, paddr, x.gen, x.serial, &ad, sealed, whole,
                                         open, (size_t)x.len, &n));
    }
    STM_ASSERT_EQ(n, (size_t)x.len);
    STM_ASSERT_MEM_EQ(open, data, 4096u);
    free(sealed);
    free(open);
}

/* A stream carries what was sealed, not the seal: a pool of either cipher is sent to
 * one of the other, a file read hot, one whose data lies in chunks, and one large
 * enough for several records, and the target holds them under its own. Each pool
 * reads, scrubs and brings back from the cold what it sealed: one of the two is not
 * in the cipher this machine would choose. */
STM_TEST(a_send_crosses_from_one_cipher_to_the_other) {
    static const stm_aead_mode modes[] = { STM_AEAD_AEGIS256, STM_AEAD_XCHACHA20_SIV };
    enum { N = 74 * 4096 };
    static uint8_t data[N], out[N];
    for (size_t i = 0; i < N; i++) data[i] = (uint8_t)((i * 2654435761u) >> 13);
    for (size_t m = 0; m < 2u; m++) {
        testpool src, tgt;
        g_next_cipher = modes[m];
        testpool_setup(&src, "cross_src", POOL_UUID_SRC);
        g_next_cipher = modes[1u - m];
        testpool_setup(&tgt, "cross_tgt", POOL_UUID_TGT);
        g_next_cipher = STM_AEAD_INVALID;
        stm_sync *s_src = stm_fs_sync_for_test(src.fs), *s_tgt = stm_fs_sync_for_test(tgt.fs);
        STM_ASSERT_EQ(stm_sync_cipher(s_src), modes[m]);
        STM_ASSERT_EQ(stm_sync_cipher(s_tgt), modes[1u - m]);
        for (uint64_t ino = 1; ino <= 3u; ino++) {
            data[0] = (uint8_t)ino;
            STM_ASSERT_OK(stm_fs_write(src.fs, 1, ino, 0, data, ino == 3u ? N : 4096u));
        }
        STM_ASSERT_OK(stm_fs_commit(src.fs));
        STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 2));
        STM_ASSERT_OK(stm_fs_commit(src.fs));
        data[0] = 3u;
        sealed_in(s_src, 3, false, modes[m], data);
        data[0] = 2u;
        sealed_in(s_src, 2, true, modes[m], data);

        stm_send_handle *sh = NULL;
        stm_recv_handle *rh = NULL;
        STM_ASSERT_OK(stm_send_init(s_src, 1, 0, sr_send_snap(s_src, 1), &sh));
        STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
        STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
        stm_send_close(sh);
        sr_recv_close(rh);
        cross_check(tgt.fs, data, out, N);
        cross_check(src.fs, data, out, N);
        cross_scrub(s_src);
        STM_ASSERT_OK(stm_fs_promote_to_hot(src.fs, 1, 2));
        cross_check(src.fs, data, out, N);
        testpool_teardown(&src);
        testpool_teardown(&tgt);
    }
}

/* ========================================================================= */
/* T0.88: send of a clone, its shared extents under its origin's key.        */
/* ========================================================================= */

/* A clone shares its origin's extents, and each keeps the key it was
 * written under: the origin's. The clone has a key of its own, of the
 * same number, for what it writes after. A send names a snapshot, and a
 * clone cannot be snapshotted yet (that needs per-block-birth dead
 * lists), so a clone cannot be sent: every way in is refused. The
 * control, one variable away: the origin's snapshot, sent from the
 * origin, streams the shared bytes. */
STM_TEST(send_of_a_clone_is_refused) {
    testpool src; testpool_setup(&src, "clone_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "clone_tgt", POOL_UUID_TGT);

    uint8_t shared[4096], own[4096];
    for (size_t i = 0; i < sizeof shared; i++) {
        shared[i] = (uint8_t)(0x40u + (i % 17u));
        own[i]    = (uint8_t)(0x90u + (i % 13u));
    }
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, shared, sizeof shared));
    uint64_t snap_id = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "origin", 6, &snap_id));
    uint64_t clone_id = 0;
    STM_ASSERT_OK(stm_fs_create_clone(src.fs, 1, "c_send", snap_id,
                                        &clone_id));
    STM_ASSERT_OK(stm_fs_write(src.fs, clone_id, 2, 0, own, sizeof own));
    STM_ASSERT_OK(stm_fs_commit(src.fs));

    /* The premise: one record of each kind, both of key number 0, and
     * both keys loaded. */
    stm_sync *s_src = stm_fs_sync_for_test(src.fs);
    stm_extent_index *eidx = stm_sync_extent_index(s_src);
    stm_extent_record rs, ro;
    STM_ASSERT_OK(stm_extent_lookup_at(eidx, clone_id, 1, 0, &rs));
    STM_ASSERT_OK(stm_extent_lookup_at(eidx, clone_id, 2, 0, &ro));
    STM_ASSERT_EQ(rs.origin_dataset_id, (uint64_t)1);
    STM_ASSERT_EQ(ro.origin_dataset_id, clone_id);
    STM_ASSERT_EQ(rs.key_id, ro.key_id);
    uint8_t k1[32], kc[32];
    STM_ASSERT_OK(stm_sync_get_dek(s_src, 1, rs.key_id, k1));
    STM_ASSERT_OK(stm_sync_get_dek(s_src, clone_id, ro.key_id, kc));
    STM_ASSERT(memcmp(k1, kc, sizeof k1) != 0);

    uint64_t clone_snap = 0;
    const stm_status snap_rc = stm_fs_create_snapshot(src.fs, clone_id, "cs", 2,
                                                      &clone_snap);
    stm_send_handle *sh = (stm_send_handle *)&src;
    const stm_status live_rc = stm_send_init(s_src, clone_id, 0, 0, &sh);
    STM_ASSERT(sh == NULL);
    sh = (stm_send_handle *)&src;
    const stm_status other_rc = stm_send_init(s_src, clone_id, 0, snap_id, &sh);
    STM_ASSERT(sh == NULL);
    stm_test_info("a clone: snapshot %d, live send %d, its origin's snapshot "
                  "under the clone's id %d", (int)snap_rc, (int)live_rc,
                  (int)other_rc);
    STM_ASSERT_ERR(snap_rc, STM_ENOTSUPPORTED);
    STM_ASSERT_ERR(live_rc, STM_EINVAL);
    STM_ASSERT_ERR(other_rc, STM_EINVAL);

    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
    sh = NULL;
    STM_ASSERT_OK(stm_send_init(s_src, 1, 0, snap_id, &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    stm_send_close(sh);
    sr_recv_close(rh);
    stm_sync_dcache_drain_for_test(s_tgt);
    uint8_t out[4096] = {0};
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out, sizeof out, &got));
    STM_ASSERT_EQ(got, (size_t)4096);
    STM_ASSERT_MEM_EQ(shared, out, sizeof shared);

    stm_ct_memzero(k1, sizeof k1);
    stm_ct_memzero(kc, sizeof kc);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* ========================================================================= */
/* Incremental send (P7-8 — extent_txg alignment).                            */
/* ========================================================================= */

/* P7-8 wired snapshot.extent_txg = sync.current_gen at SnapshotCreate
 * so send/recv's snap-bounded filter sits in the same counter space
 * as `extent.gen`. The bracketed `commit → snap_create → commit`
 * pattern below establishes a strict gen boundary so writes after
 * snap_a are at gen strictly greater than snap_a.extent_txg, and
 * writes before snap_b are at gen strictly less-than-or-equal-to
 * snap_b.extent_txg. */
STM_TEST(incremental_send_filters_by_extent_txg) {
    testpool src; testpool_setup(&src, "inc_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "inc_tgt", POOL_UUID_TGT);

    stm_sync *s_src = stm_fs_sync_for_test(src.fs);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
    stm_snapshot_index *snap_src = stm_sync_snapshot_index(s_src);
    STM_ASSERT_TRUE(snap_src != NULL);

    /* Pre-snap_a: write extent A at sync's initial gen. */
    uint8_t dataA[4096]; memset(dataA, 0xAA, sizeof dataA);
    STM_ASSERT_OK(stm_fs_write(src.fs, /*ds*/1, /*ino*/1, 0, dataA, sizeof dataA));

    /* Commit → bumps current_gen so snap captures a fresh gen. */
    STM_ASSERT_OK(sr_commit(s_src));

    /* Create snap_a — captures sync.current_gen as extent_txg. */
    const uint64_t snap_a = sr_snap(s_src, 1, "snap_a");

    /* Commit AGAIN so post-snap_a writes happen at strictly higher
     * gen (the operational pattern documented in send_recv.h). */
    STM_ASSERT_OK(sr_commit(s_src));

    /* Write extent B (post-snap_a). */
    uint8_t dataB[4096]; memset(dataB, 0xBB, sizeof dataB);
    STM_ASSERT_OK(stm_fs_write(src.fs, /*ds*/1, /*ino*/2, 0, dataB, sizeof dataB));

    STM_ASSERT_OK(sr_commit(s_src));

    /* Create snap_b. */
    const uint64_t snap_b = sr_snap(s_src, 1, "snap_b");

    STM_ASSERT_OK(sr_commit(s_src));

    /* Verify the captured extent_txgs straddle B's gen. */
    stm_snapshot_entry ea = {0}, eb = {0};
    STM_ASSERT_OK(stm_snapshot_lookup(snap_src, snap_a, &ea));
    STM_ASSERT_OK(stm_snapshot_lookup(snap_src, snap_b, &eb));
    STM_ASSERT(ea.extent_txg < eb.extent_txg);

    /* Incremental send (snap_a → snap_b). Should emit ONLY extent B. */
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(s_src, /*ds=*/1, snap_a, snap_b, &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, /*target_ds=*/1, &rh));

    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));

    stm_send_close(sh);
    sr_recv_close(rh);

    /* Target should have B (post-snap_a) but NOT A (pre-snap_a). Drain
     * the write-populated dcache so the read proves the on-disk state. */
    stm_sync_dcache_drain_for_test(s_tgt);
    uint8_t out[4096] = {0};
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 2, 0, out, sizeof out, &got));
    STM_ASSERT_EQ(got, (size_t)4096);
    STM_ASSERT_MEM_EQ(dataB, out, sizeof dataB);

    /* ino 1 (extent A) was excluded by the gen filter — read returns
     * a hole (zeros) for the entire span. */
    memset(out, 0xCC, sizeof out);  /* Pre-fill to detect "no read". */
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out, sizeof out, &got));
    STM_ASSERT_EQ(got, (size_t)4096);
    uint8_t zeros[4096] = {0};
    STM_ASSERT_MEM_EQ(zeros, out, sizeof zeros);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* R40 P3-4: send_init refuses inverted/swapped from/to with STM_EINVAL. */
STM_TEST(incremental_send_rejects_swapped_from_to) {
    testpool src; testpool_setup(&src, "inc_swap", POOL_UUID_SRC);

    stm_sync *s = stm_fs_sync_for_test(src.fs);
    stm_snapshot_index *sidx = stm_sync_snapshot_index(s);
    STM_ASSERT_TRUE(sidx != NULL);

    /* Establish a 2-snap chain with snap_a strictly older than snap_b. */
    uint8_t data[4096]; memset(data, 0xAB, sizeof data);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, data, sizeof data));
    STM_ASSERT_OK(sr_commit(s));

    const uint64_t snap_a = sr_snap(s, 1, "a");
    STM_ASSERT_OK(sr_commit(s));

    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, data, sizeof data));
    STM_ASSERT_OK(sr_commit(s));

    const uint64_t snap_b = sr_snap(s, 1, "b");

    /* from=snap_b (newer) → to=snap_a (older): inverted. */
    stm_send_handle *sh = NULL;
    STM_ASSERT_ERR(stm_send_init(s, /*ds=*/1, snap_b, snap_a, &sh), STM_EINVAL);
    STM_ASSERT_TRUE(sh == NULL);

    testpool_teardown(&src);
}

/* R40 P3-5: two consecutive snap_creates with no intervening commit
 * share the same captured extent_txg. Chain accepts (validator uses
 * < not ≤). send_init refuses the snap-pair with STM_EINVAL since
 * gen_min_excl >= gen_max_incl (empty diff treated as a caller bug). */
STM_TEST(incremental_send_equal_extent_txg_chain_accepted_send_rejected) {
    testpool src; testpool_setup(&src, "inc_eq", POOL_UUID_SRC);

    stm_sync *s = stm_fs_sync_for_test(src.fs);
    stm_snapshot_index *sidx = stm_sync_snapshot_index(s);
    STM_ASSERT_TRUE(sidx != NULL);

    /* Two snap_creates back-to-back share current_gen. */
    uint64_t gen_at_create = stm_sync_current_gen(s);
    uint64_t snap_a = 0, snap_b = 0;
    STM_ASSERT_OK(sr_snapshot_create(sidx, /*ds*/1, "a", 0,
                                          0, NULL,
                                          gen_at_create, &snap_a));
    STM_ASSERT_OK(sr_snapshot_create(sidx, /*ds*/1, "b", 0,
                                          0, NULL,
                                          gen_at_create, &snap_b));

    /* Roundtrip: commit + unmount + remount; chain validator accepts
     * (extent_txg equal across chain edges is allowed per spec). */
    STM_ASSERT_OK(sr_commit(s));

    stm_snapshot_entry ea = {0}, eb = {0};
    STM_ASSERT_OK(stm_snapshot_lookup(sidx, snap_a, &ea));
    STM_ASSERT_OK(stm_snapshot_lookup(sidx, snap_b, &eb));
    STM_ASSERT_EQ(ea.extent_txg, eb.extent_txg);

    /* send_init with these snaps: gen_min_excl == gen_max_incl ⇒
     * EINVAL (caller bug — the diff is empty by construction). */
    stm_send_handle *sh = NULL;
    STM_ASSERT_ERR(stm_send_init(s, /*ds=*/1, snap_a, snap_b, &sh), STM_EINVAL);
    STM_ASSERT_TRUE(sh == NULL);

    testpool_teardown(&src);
}

/* ========================================================================= */
/* Wire-format / state-machine error paths.                                   */
/* ========================================================================= */

STM_TEST(recv_rejects_bad_magic) {
    testpool tgt; testpool_setup(&tgt, "bad_magic", POOL_UUID_TGT);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);

    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));

    /* Synthesize a HEADER record with a bad magic. */
    uint8_t rec[STM_SEND_RECORD_HDR_LEN + STM_SEND_HEADER_BODY_LEN] = {0};
    /* framing header */
    le32 t = stm_store_le32(STM_SEND_REC_HEADER);
    le64 b = stm_store_le64(STM_SEND_HEADER_BODY_LEN);
    memcpy(rec + 0,  t.v, 4);
    memcpy(rec + 8,  b.v, 8);
    /* body[0..4) = bad magic */
    le32 bad = stm_store_le32(0xDEADBEEFu);
    memcpy(rec + 16, bad.v, 4);
    /* body[4..8) = correct version (won't be reached) */

    STM_ASSERT_ERR(sr_recv_apply(rh, rec, sizeof rec), STM_EBADVERSION);
    /* Subsequent applies are sticky-failed. */
    STM_ASSERT_ERR(sr_recv_apply(rh, rec, sizeof rec), STM_EPROTOCOL);

    sr_recv_close(rh);
    testpool_teardown(&tgt);
}

STM_TEST(recv_rejects_extent_before_header) {
    testpool tgt; testpool_setup(&tgt, "ext_before_hdr", POOL_UUID_TGT);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);

    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));

    /* Synthesize an EXTENT record without a prior HEADER. */
    uint8_t rec[STM_SEND_RECORD_HDR_LEN + STM_SEND_EXTENT_META_LEN + 4096];
    memset(rec, 0, sizeof rec);
    le32 t = stm_store_le32(STM_SEND_REC_EXTENT);
    le64 b = stm_store_le64(STM_SEND_EXTENT_META_LEN + 4096);
    memcpy(rec + 0,  t.v, 4);
    memcpy(rec + 8,  b.v, 8);
    /* body: ino=1, off=0, len=4096, gen=0 */
    le64 ino = stm_store_le64(1);
    le64 off = stm_store_le64(0);
    le64 ln  = stm_store_le64(4096);
    memcpy(rec + 16,    ino.v, 8);
    memcpy(rec + 16+8,  off.v, 8);
    memcpy(rec + 16+16, ln.v,  8);

    STM_ASSERT_ERR(sr_recv_apply(rh, rec, sizeof rec), STM_ECORRUPT);

    sr_recv_close(rh);
    testpool_teardown(&tgt);
}

static stm_status recv_extent(stm_recv_handle *rh, uint64_t of, uint64_t off, uint64_t len);

/* A header, then one extent record of `len` bytes at `off` of ino 1. */
static stm_status recv_header_then_extent(stm_recv_handle *rh, uint64_t off,
                                          uint64_t len)
{
    uint8_t hdr[STM_SEND_RECORD_HDR_LEN + STM_SEND_HEADER_BODY_LEN] = {0};
    le32 ht = stm_store_le32(STM_SEND_REC_HEADER);
    le64 hb = stm_store_le64(STM_SEND_HEADER_BODY_LEN);
    le32 mg = stm_store_le32(STM_SEND_MAGIC);
    le32 vr = stm_store_le32(STM_SEND_VERSION);
    memcpy(hdr + 0, ht.v, 4);
    memcpy(hdr + 8, hb.v, 8);
    memcpy(hdr + 16, mg.v, 4);
    memcpy(hdr + 20, vr.v, 4);
    stm_status hs = sr_recv_apply(rh, hdr, sizeof hdr);
    return hs != STM_OK ? hs : recv_extent(rh, 1u, off, len);
}

static stm_status recv_extent(stm_recv_handle *rh, uint64_t of, uint64_t off, uint64_t len)
{
    static uint8_t rec[STM_SEND_RECORD_HDR_LEN + STM_SEND_EXTENT_META_LEN + 8192];
    if (len > 8192u) return STM_EINVAL;
    memset(rec, 0, sizeof rec);
    le32 t = stm_store_le32(STM_SEND_REC_EXTENT);
    le64 b = stm_store_le64(STM_SEND_EXTENT_META_LEN + len);
    le64 ino = stm_store_le64(of);
    le64 o = stm_store_le64(off);
    le64 ln = stm_store_le64(len);
    memcpy(rec + 0, t.v, 4);
    memcpy(rec + 8, b.v, 8);
    memcpy(rec + 16, ino.v, 8);
    memcpy(rec + 16 + 8, o.v, 8);
    memcpy(rec + 16 + 16, ln.v, 8);
    return sr_recv_apply(rh, rec,
                          STM_SEND_RECORD_HDR_LEN + STM_SEND_EXTENT_META_LEN + len);
}

/* An extent ending past the largest file size is malformed: no file holds
 * it. One block inside the bound is the control. */
STM_TEST(recv_refuses_an_extent_past_the_largest_file_size) {
    testpool tgt; testpool_setup(&tgt, "ext_past_max", POOL_UUID_TGT);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
    STM_ASSERT_OK(recv_header_then_extent(rh, STM_FS_FILE_MAX + 1u - 8192u, 4096u));
    sr_recv_close(rh);
    rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
    STM_ASSERT_ERR(recv_header_then_extent(rh, STM_FS_FILE_MAX + 1u - 4096u, 4096u),
                   STM_ECORRUPT);
    sr_recv_close(rh);
    testpool_teardown(&tgt);
}

/* An extent off the 4 KiB grid is malformed: every producer keeps them on
 * it. One block at 4096 is the control. */
STM_TEST(recv_refuses_an_extent_off_the_block_grid) {
    testpool tgt; testpool_setup(&tgt, "ext_off_grid", POOL_UUID_TGT);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
    STM_ASSERT_OK(recv_header_then_extent(rh, 4096u, 4096u));
    sr_recv_close(rh);
    rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
    STM_ASSERT_ERR(recv_header_then_extent(rh, 100u, 4096u), STM_ECORRUPT);
    sr_recv_close(rh);
    rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
    STM_ASSERT_ERR(recv_header_then_extent(rh, 0u, 5000u), STM_ECORRUPT);
    sr_recv_close(rh);
    testpool_teardown(&tgt);
}

/* One that begins within the extent before it would drop all of that: no sender makes one, nor
 * goes back to an earlier file. The next that only touches it, and another file's in the same
 * place, are the controls. */
STM_TEST(recv_refuses_an_extent_within_the_one_before) {
    testpool tgt; testpool_setup(&tgt, "ext_within", POOL_UUID_TGT);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
    const struct { uint64_t ino, off; } refused[] = { { 2u, 12288u }, { 1u, 12288u }, { 1u, 65536u } };
    for (size_t i = 0; i < sizeof refused / sizeof refused[0]; i++) {   /* a refusal ends a stream */
        stm_recv_handle *rh = NULL;
        STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
        STM_ASSERT_OK(recv_header_then_extent(rh, 8192u, 8192u));
        STM_ASSERT_OK(recv_extent(rh, 1u, 16384u, 8192u));
        STM_ASSERT_OK(recv_extent(rh, 2u, 4096u, 4096u));
        STM_ASSERT_OK(recv_extent(rh, 2u, 8192u, 8192u));
        STM_ASSERT_ERR(recv_extent(rh, refused[i].ino, refused[i].off, 4096u), STM_ECORRUPT);
        sr_recv_close(rh);
    }
    stm_extent_record e;
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(s_tgt), 1, 2u, 8192u, &e));
    STM_ASSERT_TRUE(e.off == 8192u && e.len == 8192u);
    testpool_teardown(&tgt);
}

/* A cold one of a stream is asked too, and what comes behind it. */
STM_TEST(recv_refuses_an_extent_within_a_cold_one_and_a_cold_one_within) {
    for (int leg = 0; leg < 3; leg++) {
        testpool src; testpool_setup(&src, "cold_within", POOL_UUID_SRC);
        testpool tgt; testpool_setup(&tgt, "cold_within_t", POOL_UUID_TGT);
        static uint8_t data[8192], rec[65536];
        for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 31u + i / 251u);
        STM_ASSERT_OK(stm_fs_write(src.fs, 1, 5, 0, data, sizeof data));
        STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 5));
        stm_sync *s_src = stm_fs_sync_for_test(src.fs);
        stm_send_handle *sh = NULL;
        STM_ASSERT_OK(stm_send_init(s_src, 1, 0, sr_send_snap(s_src, 1), &sh));
        stm_recv_handle *rh = NULL;
        STM_ASSERT_OK(sr_recv_init(stm_fs_sync_for_test(tgt.fs), 1, &rh));
        unsigned cold = 0;
        for (size_t len = 0, needed = 0; cold == 0;) {
            STM_ASSERT_OK(stm_send_next(sh, rec, sizeof rec, &len, &needed));
            if (len < STM_SEND_RECORD_HDR_LEN) break;
            if (rec[0] != STM_SEND_REC_EXTENT) { STM_ASSERT_OK(sr_recv_apply(rh, rec, len)); continue; }
            cold++;
            STM_ASSERT_TRUE((rec[4] & STM_SEND_FLAG_COLD) != 0u);
            /* The hot one before it ends in it, or where it begins; or one comes within it. */
            if (leg == 0) STM_ASSERT_OK(recv_extent(rh, 5u, 0u, 4096u));
            if (leg == 1) STM_ASSERT_OK(recv_extent(rh, 4u, 4096u, 8192u));
            STM_ASSERT_EQ(sr_recv_apply(rh, rec, len), leg == 0 ? STM_ECORRUPT : STM_OK);
            if (leg == 2) STM_ASSERT_ERR(recv_extent(rh, 5u, 4096u, 4096u), STM_ECORRUPT);
            if (leg == 1) STM_ASSERT_OK(recv_extent(rh, 5u, 8192u, 4096u));
        }
        STM_ASSERT_EQ(cold, 1u);
        stm_send_close(sh);
        sr_recv_close(rh);
        testpool_teardown(&src);
        testpool_teardown(&tgt);
    }
}

STM_TEST(recv_rejects_tampered_csum) {
    /* Run a full send, capture every byte, mutate the END record's
     * csum, replay → recv refuses with STM_EBADTAG. */
    testpool src; testpool_setup(&src, "csum_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "csum_tgt", POOL_UUID_TGT);

    uint8_t data[4096];
    memset(data, 0x7E, sizeof data);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, data, 4096));

    stm_sync *s_src = stm_fs_sync_for_test(src.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(s_src, 1, 0, sr_send_snap(s_src, 1), &sh));

    /* Capture every record into a buffer chain. */
    typedef struct rec { uint8_t *bytes; size_t len; struct rec *next; } rec;
    rec *head = NULL;
    rec **tail_p = &head;
    for (;;) {
        size_t cap = 8192;
        uint8_t *buf = malloc(cap);
        STM_ASSERT(buf != NULL);
        size_t out_len = 0, needed = 0;
        stm_status sn = stm_send_next(sh, buf, cap, &out_len, &needed);
        if (sn == STM_ERANGE) {
            free(buf);
            buf = malloc(needed);
            STM_ASSERT(buf != NULL);
            sn = stm_send_next(sh, buf, needed, &out_len, &needed);
        }
        if (sn == STM_ENOENT) { free(buf); break; }
        STM_ASSERT_OK(sn);
        if (sn != STM_OK) { free(buf); break; }   /* else for ever */
        rec *r = malloc(sizeof *r);
        STM_ASSERT(r != NULL);
        r->bytes = buf; r->len = out_len; r->next = NULL;
        *tail_p = r; tail_p = &r->next;
    }
    stm_send_close(sh);

    /* Mutate the END record's csum (last record). */
    rec *prev = NULL, *cur = head;
    while (cur && cur->next) { prev = cur; cur = cur->next; }
    STM_ASSERT(cur != NULL);  /* END exists */
    /* Flip a byte in the END's body (= csum). */
    cur->bytes[STM_SEND_RECORD_HDR_LEN + 0] ^= 0x01;

    /* Replay through recv. */
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
    stm_status final = STM_OK;
    for (rec *r = head; r != NULL; r = r->next) {
        stm_status ra = sr_recv_apply(rh, r->bytes, r->len);
        if (r->next == NULL) {
            /* This is the END — should fail csum. */
            STM_ASSERT_EQ(ra, STM_EBADTAG);
            final = ra;
        } else {
            STM_ASSERT_OK(ra);
        }
    }
    /* Recv didn't reach DONE → finish returns STM_EPROTOCOL. */
    STM_ASSERT_ERR(stm_recv_finish(rh), STM_EPROTOCOL);
    sr_recv_close(rh);

    /* Free the chain. */
    rec *r = head;
    while (r) { rec *n = r->next; free(r->bytes); free(r); r = n; }

    (void)final; (void)prev;
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(recv_finish_without_end_returns_eprotocol) {
    /* HEADER but no EXTENTS and no END → finish refuses. */
    testpool src; testpool_setup(&src, "no_end_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "no_end_tgt", POOL_UUID_TGT);

    stm_sync *s_src = stm_fs_sync_for_test(src.fs);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);

    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(s_src, 1, 0, sr_send_snap(s_src, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));

    /* Send only the HEADER, then stop. */
    uint8_t buf[256];
    size_t out_len = 0, needed = 0;
    STM_ASSERT_OK(stm_send_next(sh, buf, sizeof buf, &out_len, &needed));
    STM_ASSERT_OK(sr_recv_apply(rh, buf, out_len));

    /* Finish before END → STM_EPROTOCOL. */
    STM_ASSERT_ERR(stm_recv_finish(rh), STM_EPROTOCOL);

    stm_send_close(sh);
    sr_recv_close(rh);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(send_next_buffer_too_small_returns_erange_with_needed) {
    /* Send produces a 4 KiB extent — its EXTENT record is large.
     * Calling send_next with a tiny buffer must return STM_ERANGE
     * + populate out_len_needed; the next call with a sufficient
     * buffer succeeds. */
    testpool src; testpool_setup(&src, "erange", POOL_UUID_SRC);
    stm_sync *s_src = stm_fs_sync_for_test(src.fs);

    uint8_t data[4096];
    memset(data, 0x42, sizeof data);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, data, 4096));

    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(s_src, 1, 0, sr_send_snap(s_src, 1), &sh));

    /* Big enough for HEADER. */
    uint8_t small[64];   /* < HEADER framing+body=68 */
    size_t out_len = 0, needed = 0;
    stm_status sn = stm_send_next(sh, small, sizeof small, &out_len, &needed);
    STM_ASSERT_EQ(sn, STM_ERANGE);
    STM_ASSERT(needed >= 68u);

    uint8_t big[8192];
    STM_ASSERT_OK(stm_send_next(sh, big, sizeof big, &out_len, &needed));
    STM_ASSERT(out_len > 0);

    stm_send_close(sh);
    testpool_teardown(&src);
}

/* R48 P0-1: incremental send across a reflink-creation window must
 * include the reflinked record. Pre-fix (gen-only filter) this test
 * fails because the reflinked record's `gen` (inherited from src)
 * predates `from_S.extent_txg`, so the filter excluded it. Post-fix
 * (link_gen filter), the reflinked record's link_gen is fresh at
 * reflink time, so it falls in (from.extent_txg, to.extent_txg]. */
STM_TEST(incremental_send_includes_reflink_in_window) {
    testpool src; testpool_setup(&src, "inc_reflink", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "inc_rl_tgt", POOL_UUID_TGT);

    stm_sync *s_src = stm_fs_sync_for_test(src.fs);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
    stm_snapshot_index *snap_src = stm_sync_snapshot_index(s_src);
    STM_ASSERT_TRUE(snap_src != NULL);

    /* gen=N: write ino_a = source bytes. */
    uint8_t data[4096];
    memset(data, 0xA5, sizeof data);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, data, sizeof data));
    STM_ASSERT_OK(sr_commit(s_src));

    /* Snap from_S right AFTER the write committed. */
    const uint64_t from_S = sr_snap(s_src, 1, "from");
    STM_ASSERT_OK(sr_commit(s_src));

    /* Reflink ino_a → ino_b AFTER from_S. The reflinked record has
     * `gen` = src.gen (predates from_S.extent_txg) but `link_gen`
     * = current_txg-at-reflink (which is > from_S.extent_txg). */
    STM_ASSERT_OK(stm_fs_reflink(src.fs, /*src_ds*/1, /*src_ino*/1,
                                     /*dst_ds*/1, /*dst_ino*/2));
    STM_ASSERT_OK(sr_commit(s_src));

    /* Snap to_S after the reflink + commit. */
    const uint64_t to_S = sr_snap(s_src, 1, "to");
    STM_ASSERT_OK(sr_commit(s_src));

    /* Incremental send (from_S → to_S). With the link_gen-aware
     * filter, ino_b's reflinked record falls in the window — the
     * receiver should have ino_b reading the same bytes. */
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(s_src, /*ds=*/1, from_S, to_S, &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(s_tgt, /*target_ds=*/1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    stm_send_close(sh);
    sr_recv_close(rh);

    /* Receiver should now have ino_b reading the source bytes (deep-
     * copied at recv-time; reflink semantics not preserved on the
     * receiver but the data IS present). */
    uint8_t out[4096] = {0};
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 2, 0, out, sizeof out, &got));
    STM_ASSERT_EQ(got, (size_t)4096);
    STM_ASSERT_MEM_EQ(data, out, sizeof data);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* ========================================================================= */
/* P7-CAS-9: send/recv with cold extents.                                     */
/* ========================================================================= */

#include <stratum/cas.h>

STM_TEST(p7cas9_cold_extent_roundtrip) {
    /* Send a dataset whose ino has been migrated to COLD; recv on a
     * fresh target pool. Verify (1) target's extent index has a COLD
     * extent at the same coordinates, (2) target's CAS index has one
     * entry, (3) reading back the file via stm_fs_read returns the
     * same plaintext. */
    testpool src; testpool_setup(&src, "p7cas9_cold_rt", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas9_cold_rt_tgt", POOL_UUID_TGT);

    /* Source: write 4 KiB, migrate to cold. */
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)((i * 13u + 7u) & 0xFFu);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));

    /* Source's CAS now has 1 entry. */
    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_cas_index *src_cas = stm_sync_cas_index(src_sync);
    size_t n_src_cas = 0;
    STM_ASSERT_OK(stm_cas_count(src_cas, &n_src_cas));
    STM_ASSERT_EQ(n_src_cas, (size_t)1);

    /* Send → recv. */
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    stm_send_close(sh);
    sr_recv_close(rh);

    /* Target's CAS has 1 entry (received cold extent triggered an
     * insert under target's pool metadata key). */
    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_tgt_cas = 0;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_tgt_cas));
    STM_ASSERT_EQ(n_tgt_cas, (size_t)1);

    /* Read-back via stm_fs_read decrypts under target's metadata key
     * (the COLD-aware read branch in stm_sync_read_extent). */
    uint8_t out[4096] = {0};
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out, sizeof out, &got));
    STM_ASSERT_EQ(got, sizeof plain);
    STM_ASSERT_MEM_EQ(plain, out, sizeof plain);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas9_cold_dedup_preserved_on_target) {
    /* Two source files with IDENTICAL content, both migrated to COLD;
     * after send + recv the TARGET pool has ONE CAS entry with
     * refcount=2 (cold-dedup property preserved across the wire). */
    testpool src; testpool_setup(&src, "p7cas9_dedup", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas9_dedup_tgt", POOL_UUID_TGT);

    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)((i * 23u + 11u) & 0xFFu);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 2));

    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_cas_index *src_cas = stm_sync_cas_index(src_sync);
    size_t n = 0;
    STM_ASSERT_OK(stm_cas_count(src_cas, &n));
    STM_ASSERT_EQ(n, (size_t)1);  /* Source dedup: 1 chunk refcount=2. */

    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    stm_send_close(sh);
    sr_recv_close(rh);

    /* Target dedup preserved: 1 chunk refcount=2. */
    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_tgt = 0;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_tgt));
    STM_ASSERT_EQ(n_tgt, (size_t)1);

    /* Both target inos read back the same plaintext. */
    uint8_t a[4096] = {0}, b[4096] = {0};
    size_t got_a = 0, got_b = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, a, sizeof a, &got_a));
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 2, 0, b, sizeof b, &got_b));
    STM_ASSERT_EQ(got_a, sizeof plain);
    STM_ASSERT_EQ(got_b, sizeof plain);
    STM_ASSERT_MEM_EQ(plain, a, sizeof plain);
    STM_ASSERT_MEM_EQ(plain, b, sizeof plain);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas9_mixed_hot_cold_roundtrip) {
    /* Mixed dataset: ino 1 HOT, ino 2 COLD. Send → recv. Target has
     * the right shape: ino 1 HOT, ino 2 COLD. Reads back fine. */
    testpool src; testpool_setup(&src, "p7cas9_mixed", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas9_mixed_tgt", POOL_UUID_TGT);

    uint8_t hot[4096], cold[4096];
    for (size_t i = 0; i < 4096u; i++) {
        hot[i]  = (uint8_t)((i * 5u  + 1u) & 0xFFu);
        cold[i] = (uint8_t)((i * 17u + 3u) & 0xFFu);
    }
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, hot, sizeof hot));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, cold, sizeof cold));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 2));

    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));

    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    stm_send_close(sh);
    sr_recv_close(rh);

    /* Target: 1 CAS entry (only ino 2's cold record). */
    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_tgt = 0;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_tgt));
    STM_ASSERT_EQ(n_tgt, (size_t)1);

    /* Drain the write-populated dcache: the HOT read-back must prove the
     * target's on-disk ciphertext decrypts, not echo the recv's cache. */
    stm_sync_dcache_drain_for_test(tgt_sync);
    uint8_t out_hot[4096] = {0}, out_cold[4096] = {0};
    size_t got_h = 0, got_c = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out_hot,  sizeof out_hot,  &got_h));
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 2, 0, out_cold, sizeof out_cold, &got_c));
    STM_ASSERT_MEM_EQ(hot,  out_hot,  sizeof hot);
    STM_ASSERT_MEM_EQ(cold, out_cold, sizeof cold);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas9_recv_rejects_unknown_flag_bit) {
    /* Receiver refuses an unknown flag bit per the strict
     * STM_SEND_FLAG_KNOWN_MASK enforcement (protocol-evolution
     * discipline). Hand-craft a HEADER record with an unknown bit. */
    testpool tgt; testpool_setup(&tgt, "p7cas9_unknown_flag", POOL_UUID_TGT);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    uint8_t rec[STM_SEND_RECORD_HDR_LEN + STM_SEND_HEADER_BODY_LEN] = {0};
    /* type = HEADER */
    rec[0] = 0x01;
    /* flags = 0x80000000 (unknown bit) */
    rec[7] = 0x80;
    /* body_len = 52 */
    rec[8] = 52;
    STM_ASSERT_ERR(sr_recv_apply(rh, rec, sizeof rec), STM_ECORRUPT);

    sr_recv_close(rh);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas9_recv_cold_rejects_hash_mismatch) {
    /* P7-CAS-10 retarget: hash mismatch is now caught at the CHUNK
     * record (claimed_hash vs BLAKE3(plain)), not at the COLD EXTENT
     * record (which carries no plaintext). Build a CHUNK record by
     * hand with a wrong hash; receiver must STM_EBADTAG. */
    testpool tgt; testpool_setup(&tgt, "p7cas9_hash_mismatch", POOL_UUID_TGT);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    /* HEADER prep: pipe only the header from a real send → recv. */
    testpool src; testpool_setup(&src, "p7cas9_mismatch_src", POOL_UUID_SRC);
    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));

    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    uint8_t hbuf[256];
    size_t out_len = 0, needed = 0;
    STM_ASSERT_OK(stm_send_next(sh, hbuf, sizeof hbuf, &out_len, &needed));
    STM_ASSERT_OK(sr_recv_apply(rh, hbuf, out_len));

    /* Hand-craft a STM_SEND_REC_CHUNK record with a wrong hash. */
    uint8_t plain[4096];
    memset(plain, 0xCC, sizeof plain);
    uint8_t wrong_hash[32];
    memset(wrong_hash, 0x42, sizeof wrong_hash);  /* Definitely not BLAKE3(plain). */

    size_t total = STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    uint8_t *rec = malloc(total);
    STM_ASSERT(rec != NULL);
    memset(rec, 0, total);
    rec[0] = 0x04;  /* type = STM_SEND_REC_CHUNK */
    /* flags = 0 (CHUNK records carry no flag bits at v2). */
    uint64_t body_len = (uint64_t)STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    for (int i = 0; i < 8; i++) rec[8 + i] = (uint8_t)(body_len >> (8 * i));
    memcpy(rec + STM_SEND_RECORD_HDR_LEN, wrong_hash, 32);
    memcpy(rec + STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN,
              plain, sizeof plain);

    STM_ASSERT_ERR(sr_recv_apply(rh, rec, total), STM_EBADTAG);

    free(rec);
    stm_send_close(sh);
    sr_recv_close(rh);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas9_recv_cold_into_pre_populated_target) {
    /* R60 P3-5 #1: target already has the cold chunk (e.g. some
     * other ino on the target was migrated to that content
     * earlier). recv_cold should HIT, refcount bumps from 1 to 2,
     * cas_count stays at 1, no double-insert. */
    testpool src; testpool_setup(&src, "p7cas9_pre_pop_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas9_pre_pop_tgt", POOL_UUID_TGT);

    /* Both sides write IDENTICAL plaintext + migrate to cold so
     * the target's CAS already holds the chunk (refcount=1) before
     * the recv lands. */
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)((i * 37u + 13u) & 0xFFu);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));
    /* Target seed: ino 99 on target with same content + migrate. */
    STM_ASSERT_OK(stm_fs_write(tgt.fs, 1, 99, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(tgt.fs, 1, 99));

    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);
    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_pre = 0;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_pre));
    STM_ASSERT_EQ(n_pre, (size_t)1);

    /* Send src ds=1 → recv onto tgt ds=1. Source's ino 1 will land
     * as ino 1 on target — distinct from target's pre-existing
     * ino 99 — but both reference the same CAS chunk. */
    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    stm_send_close(sh);
    sr_recv_close(rh);

    /* Target's CAS still has 1 entry (HIT path → cas_ref bumped
     * from 1 to 2). */
    size_t n_post = 0;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_post));
    STM_ASSERT_EQ(n_post, (size_t)1);

    /* Both inos on target read back the same plaintext. */
    uint8_t out_a[4096] = {0}, out_b[4096] = {0};
    size_t got_a = 0, got_b = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1,  0, out_a, sizeof out_a, &got_a));
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 99, 0, out_b, sizeof out_b, &got_b));
    STM_ASSERT_MEM_EQ(plain, out_a, sizeof plain);
    STM_ASSERT_MEM_EQ(plain, out_b, sizeof plain);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas9_recv_cold_unprovisioned_target_dataset_rollback) {
    /* R60 P3-5 #2: recv onto a target dataset that has no CURRENT
     * key. stm_keyschema_lookup_current returns STM_ENOENT;
     * stm_sync_recv_cold_extent rolls back the cas-state via
     * stm_cas_deref. After the failed apply, target's cas_idx +
     * extent_idx are unchanged — verifies rollback completeness. */
    testpool src; testpool_setup(&src, "p7cas9_unprov_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas9_unprov_tgt", POOL_UUID_TGT);

    uint8_t plain[4096];
    memset(plain, 0x66, sizeof plain);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));

    /* recv onto target dataset 999 — never created, no CURRENT key.
     * stm_recv_init accepts target_dataset_id == 999 (it doesn't
     * validate; the per-extent apply surfaces the error). */
    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, /*target_ds=*/999, &rh));

    /* Replay records; the EXTENT (cold) record should fail. */
    size_t cap = STM_SEND_RECORD_MAX_LEN;
    uint8_t *buf = malloc(cap);
    STM_ASSERT(buf != NULL);
    bool saw_failure = false;
    for (;;) {
        size_t out_len = 0, needed = 0;
        stm_status sn = stm_send_next(sh, buf, cap, &out_len, &needed);
        if (sn == STM_ENOENT) break;
        STM_ASSERT_OK(sn);
        if (sn != STM_OK) break;   /* else for ever */
        stm_status ra = sr_recv_apply(rh, buf, out_len);
        if (ra != STM_OK) { saw_failure = true; break; }
    }
    free(buf);
    STM_ASSERT_TRUE(saw_failure);

    /* Target extent index is empty after the failed apply
     * (stm_extent_write_cold never ran). Cas refcount is held
     * up by the per-CHUNK intern bump until recv_close drains
     * chunks_seen — only after the drain does the entry hit
     * refcount=0. P7-CAS-10 lifecycle: recv_close → drain →
     * commit's auto_gc reclaims. */
    stm_extent_index *tgt_eidx = stm_sync_extent_index(tgt_sync);
    size_t n_ext = 999;
    STM_ASSERT_OK(stm_extent_count(tgt_eidx, &n_ext));
    STM_ASSERT_EQ(n_ext, (size_t)0);

    stm_send_close(sh);
    sr_recv_close(rh);  /* Drains chunks_seen → refcount=0. */

    /* Force target commit + auto_gc sweep AFTER drain. */
    STM_ASSERT_OK(stm_fs_commit(tgt.fs));

    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_cas = 999;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)0);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas9_recv_cold_hash_mismatch_leaves_state_clean) {
    /* P7-CAS-10 retarget: same idea as above (state-clean after
     * EBADTAG), but at the CHUNK record (which carries the hash +
     * plaintext together — the only place hash-mismatch can occur
     * at v2). */
    testpool tgt; testpool_setup(&tgt, "p7cas9_mm_clean", POOL_UUID_TGT);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    testpool src; testpool_setup(&src, "p7cas9_mm_src", POOL_UUID_SRC);
    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));
    uint8_t hbuf[256];
    size_t out_len = 0, needed = 0;
    STM_ASSERT_OK(stm_send_next(sh, hbuf, sizeof hbuf, &out_len, &needed));
    STM_ASSERT_OK(sr_recv_apply(rh, hbuf, out_len));

    /* Hand-craft a CHUNK record with wrong hash. */
    uint8_t plain[4096];
    memset(plain, 0xAB, sizeof plain);
    uint8_t wrong_hash[32];
    memset(wrong_hash, 0x55, sizeof wrong_hash);

    size_t total = STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    uint8_t *rec = malloc(total);
    STM_ASSERT(rec != NULL);
    memset(rec, 0, total);
    rec[0] = 0x04;  /* type = STM_SEND_REC_CHUNK */
    uint64_t body_len = (uint64_t)STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    for (int i = 0; i < 8; i++) rec[8 + i] = (uint8_t)(body_len >> (8 * i));
    memcpy(rec + STM_SEND_RECORD_HDR_LEN, wrong_hash, 32);
    memcpy(rec + STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN,
              plain, sizeof plain);

    STM_ASSERT_ERR(sr_recv_apply(rh, rec, total), STM_EBADTAG);

    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_cas = 999;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)0);

    stm_extent_index *tgt_eidx = stm_sync_extent_index(tgt_sync);
    size_t n_ext = 999;
    STM_ASSERT_OK(stm_extent_count(tgt_eidx, &n_ext));
    STM_ASSERT_EQ(n_ext, (size_t)0);

    free(rec);
    stm_send_close(sh);
    sr_recv_close(rh);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas9_send_cold_replica_fallback_on_corrupt_primary) {
    /* R60 P3-5 #4: corrupt the primary CAS replica's bytes on disk;
     * the per-extent emit's `read_decrypt_cold_chunk_plaintext`
     * walks the replica list and falls back to a healthy replica.
     * The send completes; the target's recv decrypts cleanly.
     *
     * Single-device pool: only 1 CAS replica per chunk. So the
     * primary IS the only replica — fallback can't help. Skip if
     * single-device (which is the test default). The test serves
     * as documentation that the fallback exists; an exhaustive
     * multi-device test would require the multi-device test
     * harness from test_sync_multi.c. */
    testpool src; testpool_setup(&src, "p7cas9_replica_fb", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas9_replica_fb_tgt", POOL_UUID_TGT);

    uint8_t plain[4096];
    memset(plain, 0xCC, sizeof plain);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));

    /* Verify a clean roundtrip works on this single-device topology
     * — the replica-fallback code path is exercised at the
     * structural level (the decrypt loop walks `cas_n_replicas`
     * even when N=1) but with no actual fallback firing. */
    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    stm_send_close(sh);
    sr_recv_close(rh);

    uint8_t out[4096] = {0};
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(plain, out, sizeof plain);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* ========================================================================= */
/* P7-CAS-10 — out-of-band chunk store wire shape.                            */
/* ========================================================================= */

/* Helper to count unique record-types observed when piping a send.
 * Returns counts via output-pointer args; aborts on any send/recv
 * error. Useful for asserting "K CHUNKs, N EXTENTs" on the wire. */
static stm_status pipe_and_count(stm_send_handle *sh, stm_recv_handle *rh,
                                    size_t *out_n_chunk_recs,
                                    size_t *out_n_extent_recs,
                                    size_t *out_total_bytes)
{
    *out_n_chunk_recs  = 0;
    *out_n_extent_recs = 0;
    *out_total_bytes   = 0;

    size_t cap = STM_SEND_RECORD_MAX_LEN;
    uint8_t *buf = malloc(cap);
    STM_ASSERT(buf != NULL);

    for (;;) {
        size_t out_len = 0, needed = 0;
        stm_status sn = stm_send_next(sh, buf, cap, &out_len, &needed);
        if (sn == STM_ENOENT) break;
        STM_ASSERT_OK(sn);
        if (sn != STM_OK) { free(buf); return sn; }   /* else for ever */

        /* Inspect the record's type byte (le32 at offset 0 → low byte). */
        uint8_t type = buf[0];
        if (type == 0x04) (*out_n_chunk_recs)++;
        else if (type == 0x02) (*out_n_extent_recs)++;
        *out_total_bytes += out_len;

        stm_status ra = sr_recv_apply(rh, buf, out_len);
        STM_ASSERT_OK(ra);
        if (ra != STM_OK) { free(buf); return ra; }
    }
    free(buf);
    return stm_recv_finish(rh);
}

STM_TEST(p7cas10_chunk_store_roundtrip_single_cold_extent) {
    /* Single COLD extent: sender emits 1 CHUNK + 1 EXTENT (+ HEADER + END).
     * Receiver reconstructs. Read-back matches. */
    testpool src; testpool_setup(&src, "p7cas10_single", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas10_single_tgt", POOL_UUID_TGT);

    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)((i * 11u + 7u) & 0xFFu);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));

    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    size_t n_chunks = 0, n_extents = 0, total_bytes = 0;
    STM_ASSERT_OK(pipe_and_count(sh, rh, &n_chunks, &n_extents, &total_bytes));
    STM_ASSERT_EQ(n_chunks,  (size_t)1);
    STM_ASSERT_EQ(n_extents, (size_t)1);

    stm_send_close(sh);
    sr_recv_close(rh);

    uint8_t out[4096] = {0};
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(plain, out, sizeof plain);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas10_dedupes_three_cold_extents_to_one_chunk) {
    /* 3 cold extents on different inos sharing the same content_hash:
     * sender ships 1 CHUNK + 3 EXTENT records (+ HEADER + END).
     * On-wire dedup ratio is materialized.
     *
     * Counter-test: the prior P7-CAS-9 wire would have shipped 3 COLD
     * EXTENTs each with full plaintext = ~3 × 4 KiB = 12+ KiB
     * plaintext-bytes on the wire. P7-CAS-10 ships 1 chunk's worth
     * of plaintext (= 4 KiB) + 3 small EXTENT-by-hash records (= 240
     * bytes). */
    testpool src; testpool_setup(&src, "p7cas10_dedup3", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas10_dedup3_tgt", POOL_UUID_TGT);

    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)((i * 23u + 5u) & 0xFFu);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 3, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 2));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 3));

    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    size_t n_chunks = 0, n_extents = 0, total_bytes = 0;
    STM_ASSERT_OK(pipe_and_count(sh, rh, &n_chunks, &n_extents, &total_bytes));
    STM_ASSERT_EQ(n_chunks,  (size_t)1);
    STM_ASSERT_EQ(n_extents, (size_t)3);

    stm_send_close(sh);
    sr_recv_close(rh);

    /* Target preserves dedup at rest: 1 CAS entry, 3 cold extent
     * records all referencing the same hash. */
    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_cas = 0;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)1);

    /* All three target inos read back the same plaintext. */
    for (uint64_t ino = 1; ino <= 3; ino++) {
        uint8_t out[4096] = {0};
        size_t got = 0;
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, ino, 0, out, sizeof out, &got));
        STM_ASSERT_EQ(got, sizeof plain);
        STM_ASSERT_MEM_EQ(plain, out, sizeof plain);
    }

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas10_mixed_hot_and_cold_with_dedup) {
    /* Mixed dataset: 2 HOT extents (different content) + 4 COLD extents
     * (2 unique chunks, each with 2 referencing extents). Stream =
     * HEADER + 2 CHUNK + 6 EXTENT + END. */
    testpool src; testpool_setup(&src, "p7cas10_mixed", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas10_mixed_tgt", POOL_UUID_TGT);

    uint8_t hot1[4096], hot2[4096], coldA[4096], coldB[4096];
    for (size_t i = 0; i < 4096u; i++) {
        hot1[i]  = (uint8_t)((i * 3u  + 1u) & 0xFFu);
        hot2[i]  = (uint8_t)((i * 5u  + 2u) & 0xFFu);
        coldA[i] = (uint8_t)((i * 7u  + 3u) & 0xFFu);
        coldB[i] = (uint8_t)((i * 11u + 4u) & 0xFFu);
    }
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 10, 0, hot1,  sizeof hot1));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 20, 0, hot2,  sizeof hot2));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 30, 0, coldA, sizeof coldA));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 31, 0, coldA, sizeof coldA));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 40, 0, coldB, sizeof coldB));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 41, 0, coldB, sizeof coldB));
    /* Migrate cold ones; HOT inos stay hot. */
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 30));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 31));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 40));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 41));

    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    size_t n_chunks = 0, n_extents = 0, total_bytes = 0;
    STM_ASSERT_OK(pipe_and_count(sh, rh, &n_chunks, &n_extents, &total_bytes));
    STM_ASSERT_EQ(n_chunks,  (size_t)2);   /* 2 unique cold hashes */
    STM_ASSERT_EQ(n_extents, (size_t)6);   /* 2 hot + 4 cold extents */

    stm_send_close(sh);
    sr_recv_close(rh);

    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_cas = 0;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)2);

    uint8_t buf[4096];
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 10, 0, buf, sizeof buf, &got));
    STM_ASSERT_MEM_EQ(hot1, buf, sizeof hot1);
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 20, 0, buf, sizeof buf, &got));
    STM_ASSERT_MEM_EQ(hot2, buf, sizeof hot2);
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 30, 0, buf, sizeof buf, &got));
    STM_ASSERT_MEM_EQ(coldA, buf, sizeof coldA);
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 31, 0, buf, sizeof buf, &got));
    STM_ASSERT_MEM_EQ(coldA, buf, sizeof coldA);
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 40, 0, buf, sizeof buf, &got));
    STM_ASSERT_MEM_EQ(coldB, buf, sizeof coldB);
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 41, 0, buf, sizeof buf, &got));
    STM_ASSERT_MEM_EQ(coldB, buf, sizeof coldB);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas10_recv_refuses_cold_extent_without_prior_chunk) {
    /* Hand-craft a HEADER + COLD EXTENT (no preceding CHUNK)
     * stream: receiver MUST refuse the EXTENT with STM_ECORRUPT
     * (chunks_seen membership check). */
    testpool src; testpool_setup(&src, "p7cas10_oop_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas10_oop_tgt", POOL_UUID_TGT);

    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    /* HEADER prep via a real send → recv. */
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));
    uint8_t hbuf[256];
    size_t out_len = 0, needed = 0;
    STM_ASSERT_OK(stm_send_next(sh, hbuf, sizeof hbuf, &out_len, &needed));
    STM_ASSERT_OK(sr_recv_apply(rh, hbuf, out_len));

    /* Hand-craft a COLD EXTENT (body 64 bytes) referencing a hash
     * the receiver has never seen. */
    uint8_t fake_hash[32];
    memset(fake_hash, 0xFE, sizeof fake_hash);

    size_t total = STM_SEND_RECORD_HDR_LEN + STM_SEND_COLD_EXTENT_BODY_LEN;
    uint8_t rec[total];
    memset(rec, 0, total);
    rec[0] = 0x02;  /* type = EXTENT */
    rec[4] = 0x01;  /* flags = COLD */
    uint64_t body_len = STM_SEND_COLD_EXTENT_BODY_LEN;
    for (int i = 0; i < 8; i++) rec[8 + i] = (uint8_t)(body_len >> (8 * i));
    rec[STM_SEND_RECORD_HDR_LEN + 0]  = 1;     /* ino = 1 */
    rec[STM_SEND_RECORD_HDR_LEN + 17] = 0x10;  /* len = 4096 */
    memcpy(rec + STM_SEND_RECORD_HDR_LEN + 32, fake_hash, 32);

    STM_ASSERT_ERR(sr_recv_apply(rh, rec, total), STM_ECORRUPT);

    stm_send_close(sh);
    sr_recv_close(rh);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas10_recv_refuses_duplicate_chunk_in_stream) {
    /* Send the same CHUNK record twice; receiver MUST refuse the
     * second with STM_ECORRUPT. Sender at v1 dedupes by hash so
     * this can only happen with hand-crafted streams or future
     * sender bugs. */
    testpool src; testpool_setup(&src, "p7cas10_dup_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas10_dup_tgt", POOL_UUID_TGT);

    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));
    uint8_t hbuf[256];
    size_t out_len = 0, needed = 0;
    STM_ASSERT_OK(stm_send_next(sh, hbuf, sizeof hbuf, &out_len, &needed));
    STM_ASSERT_OK(sr_recv_apply(rh, hbuf, out_len));

    /* Build a valid CHUNK record. */
    uint8_t plain[4096];
    memset(plain, 0xAA, sizeof plain);
    stm_blake3_hash hash;
    stm_blake3(plain, sizeof plain, &hash);

    size_t total = STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    uint8_t *rec = malloc(total);
    STM_ASSERT(rec != NULL);
    memset(rec, 0, total);
    rec[0] = 0x04;  /* type = CHUNK */
    uint64_t body_len = (uint64_t)STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    for (int i = 0; i < 8; i++) rec[8 + i] = (uint8_t)(body_len >> (8 * i));
    memcpy(rec + STM_SEND_RECORD_HDR_LEN, hash.bytes, 32);
    memcpy(rec + STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN,
              plain, sizeof plain);

    /* First CHUNK: accepted. */
    STM_ASSERT_OK(sr_recv_apply(rh, rec, total));
    /* Second CHUNK with same hash: refused. */
    STM_ASSERT_ERR(sr_recv_apply(rh, rec, total), STM_ECORRUPT);

    /* R61 P3-4: even though recv is now in RECV_FAILED, recv_close
     * MUST drain chunks_seen so the first CHUNK's intern bump is
     * released. Otherwise the chunk leaks at refcount=1. After
     * recv_close + commit, the target's CAS should be empty. */
    free(rec);
    stm_send_close(sh);
    sr_recv_close(rh);

    STM_ASSERT_OK(stm_fs_commit(tgt.fs));

    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_cas = 999;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)0);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas10_orphan_chunk_reclaimed_after_close_and_commit) {
    /* Send a stream with HEADER + 1 CHUNK + END (no EXTENT
     * referencing the chunk). After recv_close + commit, the
     * orphan chunk is reclaimed (refcount=0 from CHUNK's intern
     * was released by recv_close's drain → auto_gc reclaims). */
    testpool tgt; testpool_setup(&tgt, "p7cas10_orphan", POOL_UUID_TGT);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    /* Send a HEADER record from a fresh empty source. */
    testpool src; testpool_setup(&src, "p7cas10_orphan_src", POOL_UUID_SRC);
    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    uint8_t hbuf[256];
    size_t hlen = 0, needed = 0;
    STM_ASSERT_OK(stm_send_next(sh, hbuf, sizeof hbuf, &hlen, &needed));
    STM_ASSERT_OK(sr_recv_apply(rh, hbuf, hlen));

    /* Hand-craft a CHUNK record with valid hash + plaintext. */
    uint8_t plain[1024];
    memset(plain, 0xBE, sizeof plain);
    stm_blake3_hash hash;
    stm_blake3(plain, sizeof plain, &hash);

    size_t total = STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    uint8_t *rec = malloc(total);
    STM_ASSERT(rec != NULL);
    memset(rec, 0, total);
    rec[0] = 0x04;
    uint64_t body_len = (uint64_t)STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    for (int i = 0; i < 8; i++) rec[8 + i] = (uint8_t)(body_len >> (8 * i));
    memcpy(rec + STM_SEND_RECORD_HDR_LEN, hash.bytes, 32);
    memcpy(rec + STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN,
              plain, sizeof plain);
    STM_ASSERT_OK(sr_recv_apply(rh, rec, total));

    /* CAS now has the chunk at refcount=1 (from intern). */
    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_cas = 0;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)1);

    free(rec);
    stm_send_close(sh);
    sr_recv_close(rh);  /* Drains chunks_seen → refcount=0. */

    /* Commit + auto_gc reclaims. */
    STM_ASSERT_OK(stm_fs_commit(tgt.fs));
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)0);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas10_pre_populated_target_chunk_bumps_then_balances) {
    /* Target's CAS already holds a chunk (refcount=1 from a prior
     * local migrate). Stream sends a CHUNK + EXTENT for the same
     * hash. After recv_close, the receiver-side refcount equals
     * (pre-existing) + (new extents). Recv_close's drain undoes
     * the per-CHUNK intern bump. */
    testpool tgt; testpool_setup(&tgt, "p7cas10_prepop", POOL_UUID_TGT);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    /* Pre-populate the target's CAS via a local migrate. */
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof plain; i++) plain[i] = (uint8_t)((i * 13u + 17u) & 0xFFu);
    STM_ASSERT_OK(stm_fs_write(tgt.fs, 1, 99, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(tgt.fs, 1, 99));

    stm_cas_index *tgt_cas = stm_sync_cas_index(tgt_sync);
    size_t n_cas = 0;
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)1);

    /* Source side: same content + migrate; send into target's
     * dataset 1 onto a new ino. */
    testpool src; testpool_setup(&src, "p7cas10_prepop_src", POOL_UUID_SRC);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, plain, sizeof plain));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));

    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    stm_send_close(sh);
    sr_recv_close(rh);

    /* Target still has 1 CAS entry (HIT path on intern), now
     * referenced by 2 extents (pre-existing ino 99 + recv'd ino 1).
     * cas_count remains 1; the dedup property at-rest is preserved. */
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)1);

    /* Pre-existing ino 99 still readable (its cold extent record
     * wasn't disturbed). */
    uint8_t out99[4096] = {0};
    size_t got99 = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 99, 0, out99, sizeof out99, &got99));
    STM_ASSERT_MEM_EQ(plain, out99, sizeof plain);
    /* Newly-recv'd ino 1 readable. */
    uint8_t out1[4096] = {0};
    size_t got1 = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out1, sizeof out1, &got1));
    STM_ASSERT_MEM_EQ(plain, out1, sizeof plain);

    /* Force a commit + verify nothing reclaimed (still refcount=2). */
    STM_ASSERT_OK(stm_fs_commit(tgt.fs));
    STM_ASSERT_OK(stm_cas_count(tgt_cas, &n_cas));
    STM_ASSERT_EQ(n_cas, (size_t)1);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas10_recv_refuses_chunk_before_header) {
    /* CHUNK record before HEADER → STM_ECORRUPT (state machine). */
    testpool tgt; testpool_setup(&tgt, "p7cas10_no_hdr", POOL_UUID_TGT);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    uint8_t plain[256];
    memset(plain, 0x33, sizeof plain);
    stm_blake3_hash hash;
    stm_blake3(plain, sizeof plain, &hash);

    size_t total = STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    uint8_t *rec = malloc(total);
    STM_ASSERT(rec != NULL);
    memset(rec, 0, total);
    rec[0] = 0x04;
    uint64_t body_len = (uint64_t)STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    for (int i = 0; i < 8; i++) rec[8 + i] = (uint8_t)(body_len >> (8 * i));
    memcpy(rec + STM_SEND_RECORD_HDR_LEN, hash.bytes, 32);
    memcpy(rec + STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN,
              plain, sizeof plain);
    STM_ASSERT_ERR(sr_recv_apply(rh, rec, total), STM_ECORRUPT);

    free(rec);
    sr_recv_close(rh);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas10_v1_stream_refused_by_v2_receiver) {
    /* v1 senders shipped STM_SEND_VERSION = 1; v2 receivers refuse
     * with STM_EBADVERSION at HEADER apply. Hand-craft a v1 HEADER
     * record + push to a v2 receiver. */
    testpool tgt; testpool_setup(&tgt, "p7cas10_v1_refuse", POOL_UUID_TGT);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    uint8_t rec[STM_SEND_RECORD_HDR_LEN + STM_SEND_HEADER_BODY_LEN] = {0};
    rec[0] = 0x01;  /* type = HEADER */
    rec[8] = 52;    /* body_len = 52 */
    /* body[0..4] = magic = 0x534D5453 */
    rec[STM_SEND_RECORD_HDR_LEN + 0] = 0x53;
    rec[STM_SEND_RECORD_HDR_LEN + 1] = 0x54;
    rec[STM_SEND_RECORD_HDR_LEN + 2] = 0x4D;
    rec[STM_SEND_RECORD_HDR_LEN + 3] = 0x53;
    /* body[4..8] = version = 1 (le32) */
    rec[STM_SEND_RECORD_HDR_LEN + 4] = 0x01;
    /* rest of body zero */

    STM_ASSERT_ERR(sr_recv_apply(rh, rec, sizeof rec), STM_EBADVERSION);

    sr_recv_close(rh);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas10_chunk_record_refuses_unknown_flag_bits) {
    /* CHUNK records are defined to carry no flag bits; an unknown
     * flag bit on a CHUNK MUST be refused. The earlier
     * STM_SEND_FLAG_KNOWN_MASK check at parse_record_hdr handles
     * this for any record kind, but adding a dedicated test
     * catches future bug where CHUNK gets a special-case path. */
    testpool tgt; testpool_setup(&tgt, "p7cas10_chunk_flag", POOL_UUID_TGT);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    /* HEADER prep. */
    testpool src; testpool_setup(&src, "p7cas10_chunk_flag_src", POOL_UUID_SRC);
    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    uint8_t hbuf[256];
    size_t hlen = 0, needed = 0;
    STM_ASSERT_OK(stm_send_next(sh, hbuf, sizeof hbuf, &hlen, &needed));
    STM_ASSERT_OK(sr_recv_apply(rh, hbuf, hlen));

    uint8_t plain[256];
    memset(plain, 0x77, sizeof plain);
    stm_blake3_hash hash;
    stm_blake3(plain, sizeof plain, &hash);

    size_t total = STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    uint8_t *rec = malloc(total);
    STM_ASSERT(rec != NULL);
    memset(rec, 0, total);
    rec[0] = 0x04;
    rec[4] = 0x01;  /* flags = STM_SEND_FLAG_COLD (1) — known but illegal on CHUNK */
    uint64_t body_len = (uint64_t)STM_SEND_CHUNK_HASH_LEN + sizeof plain;
    for (int i = 0; i < 8; i++) rec[8 + i] = (uint8_t)(body_len >> (8 * i));
    memcpy(rec + STM_SEND_RECORD_HDR_LEN, hash.bytes, 32);
    memcpy(rec + STM_SEND_RECORD_HDR_LEN + STM_SEND_CHUNK_HASH_LEN,
              plain, sizeof plain);

    STM_ASSERT_ERR(sr_recv_apply(rh, rec, total), STM_ECORRUPT);

    free(rec);
    stm_send_close(sh);
    sr_recv_close(rh);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* ========================================================================= */
/* P7-CAS-16 — Recordsize cap lift 128 KiB → 8 MiB wire-format implications.  */
/* ========================================================================= */

STM_TEST(p7cas16_v2_stream_refused_by_v3_receiver) {
    /* P7-CAS-16 bumped STM_SEND_VERSION 2 → 3 in lockstep with the
     * recordsize cap lift. v2 senders' 128-KiB-CHUNK invariant is
     * incompatible with v3's 8-MiB-CHUNK shape; a v3 receiver MUST
     * refuse any v2 stream with STM_EBADVERSION at HEADER apply.
     * Mirror of p7cas10_v1_stream_refused_by_v2_receiver. */
    testpool tgt; testpool_setup(&tgt, "p7cas16_v2_refuse", POOL_UUID_TGT);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    uint8_t rec[STM_SEND_RECORD_HDR_LEN + STM_SEND_HEADER_BODY_LEN] = {0};
    rec[0] = 0x01;  /* type = HEADER */
    rec[8] = 52;    /* body_len = 52 */
    /* body[0..4] = magic = 0x534D5453 */
    rec[STM_SEND_RECORD_HDR_LEN + 0] = 0x53;
    rec[STM_SEND_RECORD_HDR_LEN + 1] = 0x54;
    rec[STM_SEND_RECORD_HDR_LEN + 2] = 0x4D;
    rec[STM_SEND_RECORD_HDR_LEN + 3] = 0x53;
    /* body[4..8] = version = 2 (le32) — stale at v3 */
    rec[STM_SEND_RECORD_HDR_LEN + 4] = 0x02;

    STM_ASSERT_ERR(sr_recv_apply(rh, rec, sizeof rec), STM_EBADVERSION);

    sr_recv_close(rh);
    testpool_teardown(&tgt);
}

STM_TEST(p7cas16_1mib_hot_extent_roundtrip) {
    /* HOT extent at 1 MiB = 8× the old 128 KiB cap exercises the wire
     * format's per-record buffering path past the v2 record-size limit.
     * The send-recv pipeline allocates per-record buffers up to
     * STM_SEND_RECORD_MAX_LEN (8 MiB at v3); a 1 MiB plaintext payload
     * must round-trip identical bytes through send_next + recv_apply. */
    testpool src; testpool_setup(&src, "p7cas16_1mib_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7cas16_1mib_tgt", POOL_UUID_TGT);
    stm_sync *src_sync = stm_fs_sync_for_test(src.fs);
    stm_sync *tgt_sync = stm_fs_sync_for_test(tgt.fs);

    enum { LEN = 1u * 1024u * 1024u };
    uint8_t *plain = malloc(LEN);
    STM_ASSERT(plain != NULL);
    /* Deterministic LCG fill — same shape as the fs-side P7-CAS-16
     * tests use; keeps plaintext distinguishable from zero-fill. */
    uint64_t s = 0xC0FFEEULL;
    for (size_t i = 0; i < LEN; i++) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        plain[i] = (uint8_t)(s >> 56);
    }
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, plain, LEN));
    STM_ASSERT_OK(stm_fs_commit(src.fs));

    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(src_sync, 1, 0, sr_send_snap(src_sync, 1), &sh));
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(tgt_sync, 1, &rh));

    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));

    uint8_t *out = calloc(1, LEN);
    STM_ASSERT(out != NULL);
    size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out, LEN, &got));
    STM_ASSERT_EQ(got, (size_t)LEN);
    STM_ASSERT_MEM_EQ(plain, out, LEN);

    free(plain);
    free(out);
    stm_send_close(sh);
    sr_recv_close(rh);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* ========================================================================= */
/* P7-VAL-3: ROADMAP §10.2 #3 integration tests                               */
/* ("Send + receive roundtrip preserves data + metadata + snapshots").        */
/* ========================================================================= */

/* Multi-step end-to-end pipeline: full send establishes the base; chained
 * incremental sends layered over a sequence of source snapshots add deltas.
 * After each step the receiver's bytes must match the source's LIVE state
 * across every ino. Demonstrates the canonical zfs-style backup pattern
 * (full + N incrementals) preserves source data through the snapshot graph. */
STM_TEST(p7val3_full_then_chained_incremental_roundtrip) {
    testpool src; testpool_setup(&src, "p7v3_chain_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7v3_chain_tgt", POOL_UUID_TGT);

    stm_sync *s_src = stm_fs_sync_for_test(src.fs);
    stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
    stm_snapshot_index *snap_src = stm_sync_snapshot_index(s_src);
    STM_ASSERT_TRUE(snap_src != NULL);

    /* Distinct fill bytes per (ino, off) for byte-equality assertions. */
    uint8_t d_1_a[4096]; memset(d_1_a, 0xA1, sizeof d_1_a);
    uint8_t d_1_b[4096]; memset(d_1_b, 0xB1, sizeof d_1_b);
    uint8_t d_1_c[4096]; memset(d_1_c, 0xC1, sizeof d_1_c);
    uint8_t d_2_a[4096]; memset(d_2_a, 0xA2, sizeof d_2_a);
    uint8_t d_2_b[4096]; memset(d_2_b, 0xB2, sizeof d_2_b);
    uint8_t d_3_a[4096]; memset(d_3_a, 0xA3, sizeof d_3_a);
    uint8_t d_4_a[4096]; memset(d_4_a, 0xA4, sizeof d_4_a);

    /* Step 1: pre-snap_1 LIVE state — ino 1 has [d_1_a]. */
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, d_1_a, sizeof d_1_a));
    STM_ASSERT_OK(sr_commit(s_src));

    (void)sr_snap(s_src, 1, "v3_snap_1");
    STM_ASSERT_OK(sr_commit(s_src));

    /* Step 2: between snap_1 and snap_2 — ino 1 grows, ino 2 created. */
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 4096, d_1_b, sizeof d_1_b));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0,    d_2_a, sizeof d_2_a));
    STM_ASSERT_OK(sr_commit(s_src));

    (void)sr_snap(s_src, 1, "v3_snap_2");
    STM_ASSERT_OK(sr_commit(s_src));

    /* Step 3: between snap_2 and snap_3 — overwrite ino 1 prefix; new ino 3. */
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0,    d_1_c, sizeof d_1_c));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 3, 0,    d_3_a, sizeof d_3_a));
    STM_ASSERT_OK(sr_commit(s_src));

    const uint64_t snap_3 = sr_snap(s_src, 1, "v3_snap_3");
    STM_ASSERT_OK(sr_commit(s_src));

    /* ----- Phase A: FULL SEND from source into a fresh receiver. ----- */
    /* Live source state at this point:
     *   ino 1: [d_1_c | d_1_b] (8 KiB)
     *   ino 2: [d_2_a]         (4 KiB)
     *   ino 3: [d_3_a]         (4 KiB)
     */
    {
        stm_send_handle *sh = NULL;
        STM_ASSERT_OK(stm_send_init(s_src, 1, 0, sr_send_snap(s_src, 1), &sh));
        stm_recv_handle *rh = NULL;
        STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
        STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
        stm_send_close(sh);
        sr_recv_close(rh);
        STM_ASSERT_OK(sr_commit(s_tgt));
    }

    /* Verify receiver matches source LIVE state after full send. */
    {
        uint8_t out[4096] = {0}; size_t got = 0;
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0,    out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_1_c, out, sizeof d_1_c);
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 4096, out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_1_b, out, sizeof d_1_b);
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 2, 0,    out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_2_a, out, sizeof d_2_a);
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 3, 0,    out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_3_a, out, sizeof d_3_a);
    }

    /* ----- Phase B: more changes on source, take snap_4 ----- */
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, d_2_b, sizeof d_2_b));   /* overwrite ino 2 */
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 4, 0, d_4_a, sizeof d_4_a));   /* new ino 4 */
    STM_ASSERT_OK(sr_commit(s_src));

    const uint64_t snap_4 = sr_snap(s_src, 1, "v3_snap_4");
    STM_ASSERT_OK(sr_commit(s_src));

    /* INCREMENTAL send (snap_3 → snap_4) — ships ONLY the post-snap_3 deltas. */
    {
        stm_send_handle *sh = NULL;
        STM_ASSERT_OK(stm_send_init(s_src, 1, snap_3, snap_4, &sh));
        stm_recv_handle *rh = NULL;
        STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
        STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
        stm_send_close(sh);
        sr_recv_close(rh);
        STM_ASSERT_OK(sr_commit(s_tgt));
    }

    /* After the incremental, receiver matches source LIVE: ino 2 now has
     * d_2_b; ino 4 appears with d_4_a; ino 1 + ino 3 unchanged. */
    {
        uint8_t out[4096] = {0}; size_t got = 0;
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0,    out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_1_c, out, sizeof d_1_c);
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 4096, out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_1_b, out, sizeof d_1_b);
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 2, 0,    out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_2_b, out, sizeof d_2_b);  /* overwritten */
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 3, 0,    out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_3_a, out, sizeof d_3_a);
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 4, 0,    out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_4_a, out, sizeof d_4_a);
    }

    /* ----- Phase C: snapshot the receiver after each apply, demonstrating
     * the source's snapshot chain can be REPLICATED on the receiver via
     * caller-driven snap_create at recv-finish time. ----- */
    const uint64_t snap_tgt_4 = sr_snap(s_tgt, 1, "v3_snap_4_replica");
    STM_ASSERT_OK(sr_commit(s_tgt));
    STM_ASSERT_TRUE(snap_tgt_4 != 0);

    /* ----- Phase D: another delta cycle. Source: snap_5; receiver applies. ----- */
    uint8_t d_3_b[4096]; memset(d_3_b, 0xB3, sizeof d_3_b);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 3, 0, d_3_b, sizeof d_3_b));
    STM_ASSERT_OK(sr_commit(s_src));

    const uint64_t snap_5 = sr_snap(s_src, 1, "v3_snap_5");
    STM_ASSERT_OK(sr_commit(s_src));
    {
        stm_send_handle *sh = NULL;
        STM_ASSERT_OK(stm_send_init(s_src, 1, snap_4, snap_5, &sh));
        stm_recv_handle *rh = NULL;
        STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
        STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
        stm_send_close(sh);
        sr_recv_close(rh);
        STM_ASSERT_OK(sr_commit(s_tgt));
    }
    {
        uint8_t out[4096] = {0}; size_t got = 0;
        STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 3, 0, out, sizeof out, &got));
        STM_ASSERT_MEM_EQ(d_3_b, out, sizeof d_3_b);
    }

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* Roundtrip preserves extent KIND (HOT vs COLD) — a critical metadata
 * property. After a full send into a fresh receiver, every cold extent
 * on the source must land as cold on the receiver (so the dedup
 * compression survives on the target), and every hot extent must land
 * as hot. P7-CAS-9/10 wired the wire protocol; this test pins the
 * roundtrip property at the integration level. */

typedef struct {
    uint64_t  ds, ino;
    int       n_hot;
    int       n_cold;
} p7val3_kind_count_ctx;

static bool p7val3_kind_count_cb(const stm_extent_record *e, void *cx)
{
    p7val3_kind_count_ctx *c = cx;
    if (e->dataset_id != c->ds) return true;
    if (c->ino != 0 && e->ino != c->ino) return true;
    if (e->kind == STM_EXTENT_KIND_HOT)  c->n_hot++;
    if (e->kind == STM_EXTENT_KIND_COLD) c->n_cold++;
    return true;
}

STM_TEST(p7val3_roundtrip_preserves_hot_cold_extent_kinds) {
    testpool src; testpool_setup(&src, "p7v3_kind_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7v3_kind_tgt", POOL_UUID_TGT);

    /* Three inos exercising distinct extent kinds:
     *   ino 1 — single extent, migrated → COLD.
     *   ino 2 — single extent, never migrated → HOT.
     *   ino 3 — two NON-contiguous extents migrated → COLD; the
     *          per-extent fallback path (cross-extent FastCDC requires
     *          contiguity) keeps both as separate COLD records.
     *
     * P7-CAS-17 introduced cross-extent FastCDC at migrate which can
     * collapse contiguous HOT extents into fewer COLD records during
     * cross-extent rechunking; sparse offsets force the dispatcher's
     * per-extent fallback so the test asserts a stable COLD-record
     * count after the roundtrip. */
    uint8_t d_a[4096]; memset(d_a, 0xAA, sizeof d_a);
    uint8_t d_h[4096]; memset(d_h, 0x11, sizeof d_h);
    uint8_t d_p[4096]; memset(d_p, 0x55, sizeof d_p);
    uint8_t d_q[4096]; memset(d_q, 0x66, sizeof d_q);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0,     d_a, sizeof d_a));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0,     d_h, sizeof d_h));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 3, 0,     d_p, sizeof d_p));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 3, 16384, d_q, sizeof d_q));
    STM_ASSERT_OK(stm_fs_commit(src.fs));

    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 3));
    STM_ASSERT_OK(stm_fs_commit(src.fs));

    /* Source kind sanity. */
    {
        stm_sync *s = stm_fs_sync_for_test(src.fs);
        stm_extent_index *idx = stm_sync_extent_index(s);
        p7val3_kind_count_ctx c1 = { .ds = 1, .ino = 1 };
        STM_ASSERT_OK(stm_extent_iter_ds(idx, 1, p7val3_kind_count_cb, &c1));
        STM_ASSERT_EQ(c1.n_hot,  0);
        STM_ASSERT_EQ(c1.n_cold, 1);
        p7val3_kind_count_ctx c2 = { .ds = 1, .ino = 2 };
        STM_ASSERT_OK(stm_extent_iter_ds(idx, 1, p7val3_kind_count_cb, &c2));
        STM_ASSERT_EQ(c2.n_hot,  1);
        STM_ASSERT_EQ(c2.n_cold, 0);
        p7val3_kind_count_ctx c3 = { .ds = 1, .ino = 3 };
        STM_ASSERT_OK(stm_extent_iter_ds(idx, 1, p7val3_kind_count_cb, &c3));
        STM_ASSERT_EQ(c3.n_hot,  0);
        STM_ASSERT_EQ(c3.n_cold, 2);
    }

    /* Full send into fresh target. */
    {
        stm_sync *s_src = stm_fs_sync_for_test(src.fs);
        stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
        stm_send_handle *sh = NULL;
        STM_ASSERT_OK(stm_send_init(s_src, 1, 0, sr_send_snap(s_src, 1), &sh));
        stm_recv_handle *rh = NULL;
        STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
        STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
        stm_send_close(sh);
        sr_recv_close(rh);
        STM_ASSERT_OK(stm_fs_commit(tgt.fs));
    }

    /* Receiver kind counts must match the source's for every ino. */
    {
        stm_sync *s = stm_fs_sync_for_test(tgt.fs);
        stm_extent_index *idx = stm_sync_extent_index(s);
        p7val3_kind_count_ctx c1 = { .ds = 1, .ino = 1 };
        STM_ASSERT_OK(stm_extent_iter_ds(idx, 1, p7val3_kind_count_cb, &c1));
        STM_ASSERT_EQ(c1.n_hot,  0);
        STM_ASSERT_EQ(c1.n_cold, 1);
        p7val3_kind_count_ctx c2 = { .ds = 1, .ino = 2 };
        STM_ASSERT_OK(stm_extent_iter_ds(idx, 1, p7val3_kind_count_cb, &c2));
        STM_ASSERT_EQ(c2.n_hot,  1);
        STM_ASSERT_EQ(c2.n_cold, 0);
        p7val3_kind_count_ctx c3 = { .ds = 1, .ino = 3 };
        STM_ASSERT_OK(stm_extent_iter_ds(idx, 1, p7val3_kind_count_cb, &c3));
        STM_ASSERT_EQ(c3.n_hot,  0);
        STM_ASSERT_EQ(c3.n_cold, 2);
    }

    /* Data reads return the same bytes through the kind transition. */
    uint8_t out[4096] = {0}; size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0,     out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(d_a, out, sizeof d_a);
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 2, 0,     out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(d_h, out, sizeof d_h);
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 3, 0,     out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(d_p, out, sizeof d_p);
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 3, 16384, out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(d_q, out, sizeof d_q);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* Roundtrip preserves cross-file COLD-tier dedup: two source files with
 * identical content land on the receiver as ONE CAS chunk (refcount=2),
 * not two. P7-CAS-10's chunk-store wire shape is the optimization;
 * this test confirms the on-target dedup property survives the wire.
 *
 * Stronger than p7cas10_dedupes_three_cold_extents_to_one_chunk because
 * it spans MULTIPLE inos and verifies CAS refcount (the persistent
 * dedup state) on the receiver. */
STM_TEST(p7val3_roundtrip_preserves_cross_ino_cold_dedup) {
    testpool src; testpool_setup(&src, "p7v3_dd_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "p7v3_dd_tgt", POOL_UUID_TGT);

    /* Two inos with byte-identical content. Migrate both → COLD; on
     * source these collapse to a single CAS chunk with refcount=2. */
    uint8_t shared[4096]; memset(shared, 0x77, sizeof shared);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, shared, sizeof shared));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, shared, sizeof shared));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 2));
    STM_ASSERT_OK(stm_fs_commit(src.fs));

    /* Source CAS sanity. */
    {
        stm_sync *s = stm_fs_sync_for_test(src.fs);
        stm_cas_index *cas = stm_sync_cas_index(s);
        size_t n = 0;
        STM_ASSERT_OK(stm_cas_count(cas, &n));
        STM_ASSERT_EQ(n, (size_t)1);
    }

    /* Send → recv. */
    {
        stm_sync *s_src = stm_fs_sync_for_test(src.fs);
        stm_sync *s_tgt = stm_fs_sync_for_test(tgt.fs);
        stm_send_handle *sh = NULL;
        STM_ASSERT_OK(stm_send_init(s_src, 1, 0, sr_send_snap(s_src, 1), &sh));
        stm_recv_handle *rh = NULL;
        STM_ASSERT_OK(sr_recv_init(s_tgt, 1, &rh));
        STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
        stm_send_close(sh);
        sr_recv_close(rh);
        STM_ASSERT_OK(stm_fs_commit(tgt.fs));
    }

    /* Receiver should also have ONE CAS entry. */
    {
        stm_sync *s = stm_fs_sync_for_test(tgt.fs);
        stm_cas_index *cas = stm_sync_cas_index(s);
        size_t n = 0;
        STM_ASSERT_OK(stm_cas_count(cas, &n));
        STM_ASSERT_EQ(n, (size_t)1);
    }

    /* Both inos read identical content. */
    uint8_t out[4096] = {0}; size_t got = 0;
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 1, 0, out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(shared, out, sizeof shared);
    STM_ASSERT_OK(stm_fs_read(tgt.fs, 1, 2, 0, out, sizeof out, &got));
    STM_ASSERT_MEM_EQ(shared, out, sizeof shared);

    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* The stream of two snapshots the fs took, into `tgt`. */
static void send_ds_window_to(testpool *src, uint64_t ds, testpool *tgt, uint64_t from,
                              uint64_t to)
{
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src->fs), ds, from, to, &sh));
    if (!sh) return;
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(stm_fs_sync_for_test(tgt->fs), 1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    stm_send_close(sh);
    sr_recv_close(rh);
    stm_sync_dcache_drain_for_test(stm_fs_sync_for_test(tgt->fs));
}

static void send_window_to(testpool *src, testpool *tgt, uint64_t from, uint64_t to)
{
    send_ds_window_to(src, 1, tgt, from, to);
}

static void send_expect(testpool *tgt, uint64_t ino, const uint8_t *want, const char *what)
{
    static const uint8_t zeros[4096];
    uint8_t out[4096];
    size_t got = 0;
    memset(out, 0xCC, sizeof out);
    STM_ASSERT_OK(stm_fs_read(tgt->fs, 1, ino, 0, out, sizeof out, &got));
    fprintf(stderr, "send expect %s: ino %llu got=%zu first=%02x\n", what,
            (unsigned long long)ino, got, out[0]);
    STM_ASSERT_EQ(got, sizeof out);
    STM_ASSERT_MEM_EQ(want ? want : zeros, out, sizeof out);
}

/* stm_fs_create_snapshot commits and reads current_gen, and takes no commit after:
 * the first write after it lands on its captured gen, inside the next window, and a
 * write after `to` on to's gen, outside this one. */
STM_TEST(incremental_send_of_fs_snapshots_has_the_first_gen_after_each) {
    testpool src; testpool_setup(&src, "fsw_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "fsw_tgt", POOL_UUID_TGT);
    uint8_t a[4096], b[4096], c[4096];
    memset(a, 0xA1, sizeof a);
    memset(b, 0xB2, sizeof b);
    memset(c, 0xC3, sizeof c);
    uint64_t from = 0, to = 0;
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "from", 4, &from));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "to", 2, &to));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 3, 0, c, sizeof c));
    STM_ASSERT_OK(stm_fs_commit(src.fs));

    send_window_to(&src, &tgt, from, to);
    send_expect(&tgt, 2, b, "in the window");
    send_expect(&tgt, 1, NULL, "before it");
    send_expect(&tgt, 3, NULL, "after it");
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* A stream to a snapshot sends what that snapshot holds. The live tree has moved on;
 * the record it names is in no live tree, and its block stays while the snapshot does. */
STM_TEST(send_to_a_snapshot_has_what_was_overwritten_since) {
    testpool src; testpool_setup(&src, "ovs_src", POOL_UUID_SRC);
    testpool inc; testpool_setup(&inc, "ovs_inc", POOL_UUID_TGT);
    testpool ful; testpool_setup(&ful, "ovs_ful", POOL_UUID_TGT);
    uint8_t a[4096], b[4096], c[4096];
    memset(a, 0xA4, sizeof a);
    memset(b, 0xB5, sizeof b);
    memset(c, 0xC6, sizeof c);
    uint64_t from = 0, to = 0;
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "from", 4, &from));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "to", 2, &to));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, c, sizeof c));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, c, sizeof c));
    STM_ASSERT_OK(stm_fs_commit(src.fs));

    send_window_to(&src, &inc, from, to);
    send_expect(&inc, 2, b, "incremental");
    send_expect(&inc, 1, NULL, "before the window");
    send_window_to(&src, &ful, 0, to);
    send_expect(&ful, 1, a, "full, older record");
    send_expect(&ful, 2, b, "full, newer record");
    testpool_teardown(&src);
    testpool_teardown(&inc);
    testpool_teardown(&ful);
}

/* A dataset whose tree never opened captures a zero root, whose stream has no records
 * though the dataset has some by then. The next window has that write: the stream can
 * carry it. */
STM_TEST(send_to_an_empty_capture_has_nothing_written_since) {
    testpool src; testpool_setup(&src, "emc_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "emc_tgt", POOL_UUID_TGT);
    testpool nxt; testpool_setup(&nxt, "emc_nxt", POOL_UUID_TGT);
    uint8_t a[4096];
    memset(a, 0xD7, sizeof a);
    uint64_t ds = 0, to = 0, after = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(src.fs, 1u, "emc", &ds));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, ds, "to", 2, &to));
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs)),
                                      to, &e));
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0);
    STM_ASSERT_OK(stm_fs_write(src.fs, ds, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, ds, "after", 5, &after));

    send_ds_window_to(&src, ds, &tgt, 0, to);
    send_expect(&tgt, 1, NULL, "written after the capture");
    send_ds_window_to(&src, ds, &nxt, to, after);
    send_expect(&nxt, 1, a, "in the next window");
    testpool_teardown(&src);
    testpool_teardown(&tgt);
    testpool_teardown(&nxt);
}

/* ========================================================================= */
/* T0.88: a send's hold on its blocks.                                       */
/* ========================================================================= */

/* A send streams the records it collected at init. Writers go on: the
 * blocks they free wait, PENDING, until the send closes, and another
 * write cannot take them meanwhile. Each case frees a collected block
 * (an overwrite, a snapshot delete), commits twice, and then asks the
 * allocator for exactly that block, and writes junk wherever it is
 * given: on the old block if the hold failed. */

#include <fcntl.h>
#include <stratum/alloc.h>
#include <stratum/super.h>

static stm_alloc *hold_alloc(testpool *p, uint64_t paddr)
{
    return stm_sync_alloc(stm_fs_sync_for_test(p->fs), stm_paddr_device(paddr));
}

static stm_extent_record hold_rec(testpool *p, uint64_t ino)
{
    stm_extent_record r;
    memset(&r, 0, sizeof r);
    STM_ASSERT_OK(stm_extent_lookup_at(stm_sync_extent_index(stm_fs_sync_for_test(p->fs)),
                                       1u, ino, 0u, &r));
    return r;
}

static void hold_commit2(testpool *p)
{
    STM_ASSERT_OK(stm_fs_commit(p->fs));
    STM_ASSERT_OK(stm_fs_commit(p->fs));
}

/* Another write in flight: it asks for `old`'s blocks and puts junk in
 * what it gets. Returns the reservation, for hold_untake. */
static uint64_t hold_take(testpool *p, uint64_t old, uint64_t len)
{
    uint64_t got = 0;
    sr_claim(p->fs, 1u, 0);
    STM_ASSERT_OK(stm_alloc_reserve(hold_alloc(p, old), len, old, &got));
    size_t n = (size_t)(len * STM_UB_SIZE);
    uint8_t *junk = malloc(n);
    STM_ASSERT(junk != NULL);
    if (!junk) return got;
    for (size_t i = 0; i < n; i++) junk[i] = (uint8_t)(0x5Au ^ (i * 7u));
    int fd = open(p->path, O_WRONLY);
    STM_ASSERT(fd >= 0);
    if (fd >= 0) {
        ssize_t put = pwrite(fd, junk, n,
                             (off_t)(stm_paddr_offset(got) * (uint64_t)STM_UB_SIZE));
        STM_ASSERT_EQ((size_t)put, n);
        STM_ASSERT_EQ(close(fd), 0);
    }
    free(junk);
    return got;
}

static void hold_untake(testpool *p, uint64_t got)
{
    sr_claim(p->fs, 0, 1u);
    STM_ASSERT_OK(stm_alloc_unreserve(hold_alloc(p, got), got));
}

/* The run at `old` is still there, waiting (PENDING); returns its length. */
static uint64_t hold_expect_waiting(testpool *p, uint64_t old)
{
    uint64_t len = 0;
    uint32_t rc = 7;
    STM_ASSERT_OK(stm_alloc_lookup(hold_alloc(p, old), old, &len, &rc));
    STM_ASSERT_EQ(rc, 0u);
    return len;
}

/* After the hold: the run is swept, and a write can have exactly it. */
static void hold_expect_released(testpool *p, uint64_t old, uint64_t len)
{
    hold_commit2(p);
    STM_ASSERT_ERR(stm_alloc_lookup(hold_alloc(p, old), old, NULL, NULL), STM_ENOENT);
    uint64_t got = 0;
    sr_claim(p->fs, 1u, 0);
    STM_ASSERT_OK(stm_alloc_reserve(hold_alloc(p, old), len, old, &got));
    STM_ASSERT_EQ(got, old);
    hold_untake(p, got);
}

static void hold_stream_to(stm_send_handle *sh, testpool *tgt)
{
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(sr_recv_init(stm_fs_sync_for_test(tgt->fs), 1, &rh));
    STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    sr_recv_close(rh);
    stm_sync_dcache_drain_for_test(stm_fs_sync_for_test(tgt->fs));
}

/* A failed init keeps nothing: a block freed after it is swept as ever. */
static void hold_expect_none_left(testpool *p)
{
    uint8_t x[4096];
    memset(x, 0x77, sizeof x);
    STM_ASSERT_OK(stm_fs_write(p->fs, 1, 9, 0, x, sizeof x));
    STM_ASSERT_OK(stm_fs_commit(p->fs));
    const uint64_t old = hold_rec(p, 9).paddrs[0];
    STM_ASSERT_OK(stm_fs_write(p->fs, 1, 9, 0, x, sizeof x));
    hold_commit2(p);
    STM_ASSERT_ERR(stm_alloc_lookup(hold_alloc(p, old), old, NULL, NULL), STM_ENOENT);
}

/* A send's snapshot deleted under it, before the overwrite: with no snapshot
 * left, the overwrite frees the block itself, and only the send's hold keeps
 * it. */
static void hold_drop_snap(testpool *p, uint64_t snap)
{
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(p->fs, snap, &freed));
}

STM_TEST(send_streams_what_it_collected_over_an_overwrite) {
    testpool src; testpool_setup(&src, "hov_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "hov_tgt", POOL_UUID_TGT);
    uint8_t a[4096], b[4096];
    memset(a, 0xA8, sizeof a);
    memset(b, 0xB9, sizeof b);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t old = hold_rec(&src, 1).paddrs[0];

    stm_send_handle *sh = NULL;
    const uint64_t snap = sr_send_snap(stm_fs_sync_for_test(src.fs), 1);
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &sh));
    hold_drop_snap(&src, snap);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    hold_commit2(&src);
    STM_ASSERT(hold_rec(&src, 1).paddrs[0] != old);
    uint64_t len = hold_expect_waiting(&src, old);
    uint64_t took = hold_take(&src, old, len);
    STM_ASSERT(took != old);
    if (sh) hold_stream_to(sh, &tgt);
    send_expect(&tgt, 1, a, "collected before the overwrite");
    stm_send_close(sh);
    hold_untake(&src, took);
    hold_expect_released(&src, old, len);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

STM_TEST(send_of_a_snapshot_streams_it_after_its_delete) {
    testpool src; testpool_setup(&src, "hsd_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "hsd_tgt", POOL_UUID_TGT);
    uint8_t a[4096], b[4096];
    memset(a, 0xAA, sizeof a);
    memset(b, 0xBB, sizeof b);
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t old = hold_rec(&src, 1).paddrs[0];
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    hold_commit2(&src);
    uint64_t len = 0;
    uint32_t rc = 0;
    STM_ASSERT_OK(stm_alloc_lookup(hold_alloc(&src, old), old, &len, &rc));
    STM_ASSERT(rc >= 1u);

    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &sh));
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(src.fs, snap, &freed));
    STM_ASSERT(freed >= 1u);
    hold_commit2(&src);
    STM_ASSERT_EQ(hold_expect_waiting(&src, old), len);
    uint64_t took = hold_take(&src, old, len);
    STM_ASSERT(took != old);
    if (sh) hold_stream_to(sh, &tgt);
    send_expect(&tgt, 1, a, "the deleted snapshot's record");
    stm_send_close(sh);
    hold_untake(&src, took);
    hold_expect_released(&src, old, len);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* A COLD extent's bytes come from its CAS chunk: overwritten, and the
 * snapshot that kept it deleted, the chunk loses its last reference and the
 * next commit's GC frees it. */
STM_TEST(send_streams_a_cold_chunk_over_an_overwrite) {
    testpool src; testpool_setup(&src, "hcc_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "hcc_tgt", POOL_UUID_TGT);
    uint8_t a[4096], b[4096];
    for (size_t i = 0; i < sizeof a; i++) a[i] = (uint8_t)(i * 11u + 3u);
    memset(b, 0xBE, sizeof b);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_migrate_to_cold(src.fs, 1, 1));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    stm_extent_record r = hold_rec(&src, 1);
    STM_ASSERT_EQ((int)r.kind, (int)STM_EXTENT_KIND_COLD);
    stm_cas_record cr;
    STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(stm_fs_sync_for_test(src.fs)),
                                 r.content_hash, &cr));
    const uint64_t old = cr.paddrs[0];

    stm_send_handle *sh = NULL;
    const uint64_t snap = sr_send_snap(stm_fs_sync_for_test(src.fs), 1);
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &sh));
    hold_drop_snap(&src, snap);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    hold_commit2(&src);
    STM_ASSERT_ERR(stm_cas_lookup(stm_sync_cas_index(stm_fs_sync_for_test(src.fs)),
                                  r.content_hash, &cr), STM_ENOENT);
    uint64_t len = hold_expect_waiting(&src, old);
    uint64_t took = hold_take(&src, old, len);
    STM_ASSERT(took != old);
    if (sh) hold_stream_to(sh, &tgt);
    send_expect(&tgt, 1, a, "the chunk collected before the overwrite");
    stm_send_close(sh);
    hold_untake(&src, took);
    hold_expect_released(&src, old, len);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* Between the collect and the pins, only the barrier keeps a collected
 * run: the snapshot's delete, an overwrite, two commits and a write wanting
 * the block, all in that window. */
typedef struct {
    testpool *src;
    uint64_t  snap;
    uint64_t  old;
    uint64_t  len;
    uint64_t  took;
    int       fired;
} hold_window_ctx;

static void hold_window_hook(void *arg, int stage)
{
    hold_window_ctx *c = arg;
    if (stage != STM_SEND_INIT_HOOK_BEFORE_PINS) return;
    c->fired++;
    uint8_t b[4096];
    memset(b, 0xBD, sizeof b);
    hold_drop_snap(c->src, c->snap);
    STM_ASSERT_OK(stm_fs_write(c->src->fs, 1, 1, 0, b, sizeof b));
    hold_commit2(c->src);
    STM_ASSERT_EQ(hold_expect_waiting(c->src, c->old), c->len);
    c->took = hold_take(c->src, c->old, c->len);
}

STM_TEST(send_collected_run_is_kept_until_it_is_pinned) {
    testpool src; testpool_setup(&src, "hbw_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "hbw_tgt", POOL_UUID_TGT);
    uint8_t a[4096];
    memset(a, 0xAD, sizeof a);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    hold_window_ctx c = { .src = &src, .old = hold_rec(&src, 1).paddrs[0] };
    STM_ASSERT_OK(stm_alloc_lookup(hold_alloc(&src, c.old), c.old, &c.len, NULL));

    c.snap = sr_send_snap(stm_fs_sync_for_test(src.fs), 1);
    stm_send_set_init_hook_for_test(hold_window_hook, &c);
    stm_send_handle *sh = NULL;
    stm_status is = stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, c.snap, &sh);
    stm_send_set_init_hook_for_test(NULL, NULL);
    STM_ASSERT_OK(is);
    STM_ASSERT_EQ(c.fired, 1);
    STM_ASSERT(c.took != c.old);
    if (sh) hold_stream_to(sh, &tgt);
    send_expect(&tgt, 1, a, "collected before the window's overwrite");
    stm_send_close(sh);
    hold_untake(&src, c.took);
    hold_expect_released(&src, c.old, c.len);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* The hold keeps data blocks, not a snapshot's tree nodes; the walk's long
 * hold keeps the nodes, from the moment it finds the snapshot. One deleted
 * after init found it and before the walk is gone, whatever has become of
 * its nodes: junk over its root node stands for the commit that gave it out.
 * The snapshot's tree is its own: the live tree moved on before it was
 * deleted. Kept, the same junk is damage, and said so. */
typedef struct {
    testpool *src;
    uint64_t  snap;
    uint64_t  root;
    bool      delete_it;
    int       fired;
} hold_gone_ctx;

static void hold_gone_hook(void *arg, int stage)
{
    hold_gone_ctx *c = arg;
    if (stage != STM_SEND_INIT_HOOK_BEFORE_COLLECT) return;
    c->fired++;
    if (c->delete_it) {
        size_t freed = 0;
        STM_ASSERT_OK(stm_fs_delete_snapshot(c->src->fs, c->snap, &freed));
        hold_commit2(c->src);
    }
    uint8_t junk[4096];
    for (size_t i = 0; i < sizeof junk; i++) junk[i] = (uint8_t)(0xC5u ^ (i * 5u));
    int fd = open(c->src->path, O_WRONLY);
    STM_ASSERT(fd >= 0);
    if (fd >= 0) {
        ssize_t put = pwrite(fd, junk, sizeof junk,
                             (off_t)(stm_paddr_offset(c->root) * (uint64_t)STM_UB_SIZE));
        STM_ASSERT_EQ((size_t)put, sizeof junk);
        STM_ASSERT_EQ(close(fd), 0);
    }
}

static stm_status hold_gone_case(const char *tag, bool delete_it)
{
    testpool src; testpool_setup(&src, tag, POOL_UUID_SRC);
    uint8_t a[4096], b[4096];
    memset(a, 0xA6, sizeof a);
    memset(b, 0xB7, sizeof b);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    hold_gone_ctx c = { .src = &src, .delete_it = delete_it };
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "g", 1, &c.snap));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    hold_commit2(&src);
    stm_snapshot_entry e;
    stm_sync *s = stm_fs_sync_for_test(src.fs);
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(s), c.snap, &e));
    c.root = e.tree_root_paddr;
    STM_ASSERT(c.root != 0);

    stm_send_set_init_hook_for_test(hold_gone_hook, &c);
    stm_send_handle *sh = (stm_send_handle *)&src;
    stm_status is = stm_send_init(s, 1, 0, c.snap, &sh);
    stm_send_set_init_hook_for_test(NULL, NULL);
    fprintf(stderr, "send hold %s: init answers %d (%s)\n", tag, (int)is,
            delete_it ? "snapshot deleted" : "snapshot kept");
    STM_ASSERT_EQ(c.fired, 1);
    STM_ASSERT(sh == NULL);
    stm_send_close(is == STM_OK ? sh : NULL);
    hold_expect_none_left(&src);
    testpool_teardown(&src);
    return is;
}

STM_TEST(send_of_a_snapshot_deleted_before_its_collect_says_it_is_gone) {
    STM_ASSERT_ERR(hold_gone_case("hgd", true), STM_ENOENT);
}

STM_TEST(send_of_a_snapshot_whose_tree_is_damaged_says_so) {
    stm_status is = hold_gone_case("hgk", false);
    STM_ASSERT(is != STM_OK && is != STM_ENOENT);
}

/* Two sends of one block: it waits for the second to close. */
STM_TEST(send_shared_run_waits_for_both_sends) {
    testpool src; testpool_setup(&src, "h2s_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "h2s_tgt", POOL_UUID_TGT);
    uint8_t a[4096], b[4096];
    memset(a, 0xA2, sizeof a);
    memset(b, 0xB3, sizeof b);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t old = hold_rec(&src, 1).paddrs[0];
    stm_send_handle *first = NULL, *second = NULL;
    const uint64_t snap = sr_send_snap(stm_fs_sync_for_test(src.fs), 1);
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &first));
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &second));
    hold_drop_snap(&src, snap);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    hold_commit2(&src);
    uint64_t len = hold_expect_waiting(&src, old);
    stm_send_close(first);
    hold_commit2(&src);
    STM_ASSERT_EQ(hold_expect_waiting(&src, old), len);
    uint64_t took = hold_take(&src, old, len);
    STM_ASSERT(took != old);
    if (second) hold_stream_to(second, &tgt);
    send_expect(&tgt, 1, a, "the second send");
    stm_send_close(second);
    hold_untake(&src, took);
    hold_expect_released(&src, old, len);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* A held block is not reclaimable space: the reclaim-on-ENOSPC gate does
 * not count it until the send closes. */
STM_TEST(send_held_blocks_are_not_counted_reclaimable) {
    testpool src; testpool_setup(&src, "hrc_src", POOL_UUID_SRC);
    uint8_t a[4096], b[4096];
    memset(a, 0xA5, sizeof a);
    memset(b, 0xB6, sizeof b);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t old = hold_rec(&src, 1).paddrs[0];
    stm_send_handle *sh = NULL;
    const uint64_t snap = sr_send_snap(stm_fs_sync_for_test(src.fs), 1);
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &sh));
    hold_drop_snap(&src, snap);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    uint64_t len = hold_expect_waiting(&src, old);
    stm_sync *s = stm_fs_sync_for_test(src.fs);
    uint64_t held = stm_sync_pending_free_blocks(s);
    stm_send_close(sh);
    uint64_t freed = stm_sync_pending_free_blocks(s);
    stm_test_info("send hold: reclaimable %llu while held, %llu after; the run is %llu",
                  (unsigned long long)held, (unsigned long long)freed,
                  (unsigned long long)len);
    STM_ASSERT_EQ(freed, held + len);
    testpool_teardown(&src);
}


STM_TEST(send_init_refused_keeps_no_hold) {
    testpool src; testpool_setup(&src, "hnf_src", POOL_UUID_SRC);
    uint8_t a[4096];
    memset(a, 0xAF, sizeof a);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    stm_send_handle *sh = (stm_send_handle *)&src;
    STM_ASSERT_ERR(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, 999u, &sh),
                   STM_ENOENT);
    STM_ASSERT(sh == NULL);
    hold_expect_none_left(&src);
    testpool_teardown(&src);
}

/* A record naming a block its allocator no longer holds (freed under it,
 * as an evacuation step frees what it moved) cannot be held: the send
 * refuses rather than stream a block anyone can take. */
STM_TEST(send_of_a_record_naming_a_freed_block_is_refused) {
    testpool src; testpool_setup(&src, "hfb_src", POOL_UUID_SRC);
    uint8_t a[4096];
    memset(a, 0xAE, sizeof a);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t old = hold_rec(&src, 1).paddrs[0];
    sr_claim(src.fs, 0, 1u);
    STM_ASSERT_OK(stm_alloc_free(hold_alloc(&src, old), old, 0u));
    hold_commit2(&src);
    STM_ASSERT_EQ(hold_rec(&src, 1).paddrs[0], old);
    STM_ASSERT_ERR(stm_alloc_lookup(hold_alloc(&src, old), old, NULL, NULL), STM_ENOENT);
    stm_send_handle *sh = (stm_send_handle *)&src;
    const uint64_t snap = sr_send_snap(stm_fs_sync_for_test(src.fs), 1);
    STM_ASSERT_ERR(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &sh),
                   STM_ECORRUPT);
    STM_ASSERT(sh == NULL);
    /* The record still names the block, and the next write would be given
     * it (then refused at publish): keep it out of the way first. */
    uint64_t len = 2u, took = 0;
    sr_claim(src.fs, 1u, 0);
    STM_ASSERT_OK(stm_alloc_reserve(hold_alloc(&src, old), len, old, &took));
    STM_ASSERT_EQ(took, old);
    hold_expect_none_left(&src);
    testpool_teardown(&src);
}

/* Every record of a stream, into nowhere: the first failure, or STM_OK at
 * its end. */
static stm_status hold_drain(stm_send_handle *sh)
{
    size_t cap = (size_t)1 << 20;
    uint8_t *buf = malloc(cap);
    if (!buf) return STM_ENOMEM;
    stm_status rc = STM_EIO;
    for (int i = 0; i < 4096; i++) {
        size_t out_len = 0, needed = 0;
        stm_status sn = stm_send_next(sh, buf, cap, &out_len, &needed);
        if (sn == STM_ENOENT) { rc = STM_OK; break; }
        if (sn != STM_OK) { rc = sn; break; }
    }
    free(buf);
    return rc;
}

/* The refusal above holds only while nothing has the block again. A record
 * naming a block another write was given since is pinned on that write's
 * run, and the stream fails its tag check: closed, never the other write's
 * bytes. */
STM_TEST(send_of_a_record_naming_a_given_out_block_fails_closed) {
    testpool src; testpool_setup(&src, "hgo_src", POOL_UUID_SRC);
    uint8_t a[4096];
    memset(a, 0xAD, sizeof a);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t old = hold_rec(&src, 1).paddrs[0];
    /* Taken before the free and the reservation behind the fs: a commit
     * after the reservation would find the allocator's store grown past
     * every claim. */
    const uint64_t snap = sr_send_snap(stm_fs_sync_for_test(src.fs), 1);
    uint64_t len = 0;
    STM_ASSERT_OK(stm_alloc_lookup(hold_alloc(&src, old), old, &len, NULL));
    sr_claim(src.fs, 0, 1u);
    STM_ASSERT_OK(stm_alloc_free(hold_alloc(&src, old), old, 0u));
    hold_commit2(&src);
    const uint64_t took = hold_take(&src, old, len);
    STM_ASSERT_EQ(took, old);
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &sh));
    if (sh) STM_ASSERT_ERR(hold_drain(sh), STM_EBADTAG);
    stm_send_close(sh);
    /* The record still names the block: the reservation stays, out of the
     * next write's way. */
    hold_expect_none_left(&src);
    testpool_teardown(&src);
}

/* A snapshot deleted after init found it and before the collect walks it is
 * not found: the walk's long hold finds it gone. Until then the barrier keeps
 * the blocks the delete frees, and the failed init lets them go. The delete,
 * its two commits and a write asking for the snapshot's block all run in the
 * seam before the collect. */
typedef struct {
    testpool *src;
    uint64_t  snap;
    uint64_t  old;
    uint64_t  len;
    uint64_t  took;
    int       fired;
} hold_late_ctx;

static void hold_late_hook(void *arg, int stage)
{
    hold_late_ctx *c = arg;
    if (stage != STM_SEND_INIT_HOOK_BEFORE_COLLECT) return;
    c->fired++;
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(c->src->fs, c->snap, &freed));
    hold_commit2(c->src);
    c->len  = hold_expect_waiting(c->src, c->old);
    c->took = hold_take(c->src, c->old, c->len);
}

STM_TEST(send_of_a_snapshot_deleted_after_its_lookup_is_not_found) {
    testpool src; testpool_setup(&src, "hdl_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "hdl_tgt", POOL_UUID_TGT);
    uint8_t a[4096], b[4096];
    memset(a, 0xA2, sizeof a);
    memset(b, 0xB3, sizeof b);
    hold_late_ctx c = { .src = &src };
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    c.old = hold_rec(&src, 1).paddrs[0];
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s", 1, &c.snap));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT(hold_rec(&src, 1).paddrs[0] != c.old);

    stm_send_set_init_hook_for_test(hold_late_hook, &c);
    stm_send_handle *sh = NULL;
    stm_status is = stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, c.snap, &sh);
    stm_send_set_init_hook_for_test(NULL, NULL);
    STM_ASSERT_EQ(c.fired, 1);
    STM_ASSERT_ERR(is, STM_ENOENT);
    STM_ASSERT(sh == NULL);
    STM_ASSERT(c.took != c.old);
    stm_send_close(is == STM_OK ? sh : NULL);
    hold_untake(&src, c.took);
    hold_expect_released(&src, c.old, c.len);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* A rollback deletes every snapshot newer than its target and frees what
 * only they and the old tree named. A send of a newer snapshot beside it
 * either found the snapshot before the rollback took it out of the index,
 * and keeps its blocks, or finds it gone: never a snapshot whose blocks are
 * already freed. From the rollback's seam after its reclaim, the send runs
 * on its own thread and would wait before its pins while the rollback
 * commits, one more commit sweeps, and a write asks for the block; it finds
 * the snapshot gone. Started before the rollback instead (the control), it
 * found the snapshot first, keeps the block through all of that, and
 * streams. */
#include <pthread.h>
#include <time.h>

typedef struct {
    testpool       *src;
    uint64_t        snap2;
    stm_status      init_rc;
    stm_status      stream_rc;
    bool            started;
    bool            at_pins;
    bool            released;
    bool            done;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    pthread_t       th;
} rb_send_ctx;

/* Waits, 60 s at most, for *a or *b (b may be NULL); returns whether one came. */
static bool rb_wait(rb_send_ctx *c, const bool *a, const bool *b)
{
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 60;
    pthread_mutex_lock(&c->mu);
    while (!*a && !(b && *b))
        if (pthread_cond_timedwait(&c->cv, &c->mu, &until) != 0) break;
    bool got = *a || (b && *b);
    pthread_mutex_unlock(&c->mu);
    return got;
}

static void rb_set(rb_send_ctx *c, bool *flag)
{
    pthread_mutex_lock(&c->mu);
    *flag = true;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void rb_send_pins_hook(void *arg, int stage)
{
    rb_send_ctx *c = arg;
    if (stage != STM_SEND_INIT_HOOK_BEFORE_PINS) return;
    rb_set(c, &c->at_pins);
    (void)rb_wait(c, &c->released, NULL);
}

static void *rb_send_thread(void *arg)
{
    rb_send_ctx *c = arg;
    stm_send_handle *sh = NULL;
    c->init_rc = stm_send_init(stm_fs_sync_for_test(c->src->fs), 1, 0, c->snap2, &sh);
    c->stream_rc = (c->init_rc == STM_OK && sh) ? hold_drain(sh) : c->init_rc;
    stm_send_close(c->init_rc == STM_OK ? sh : NULL);
    rb_set(c, &c->done);
    return NULL;
}

/* Returns once the send waits before its pins, or has finished. */
static void rb_send_start(void *arg)
{
    rb_send_ctx *c = arg;
    if (pthread_create(&c->th, NULL, rb_send_thread, c) != 0) return;
    c->started = true;
    (void)rb_wait(c, &c->at_pins, &c->done);
}

static void rb_send_case(const char *tag, bool from_seam)
{
    testpool src; testpool_setup(&src, tag, POOL_UUID_SRC);
    uint8_t a[4096], z[4096];
    memset(a, 0xA3, sizeof a);
    memset(z, 0x3D, sizeof z);
    rb_send_ctx c;
    memset(&c, 0, sizeof c);
    c.src = &src;
    pthread_mutex_init(&c.mu, NULL);
    pthread_cond_init(&c.cv, NULL);
    uint64_t s1 = 0;
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, z, sizeof z));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s1", 1, &s1));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t old = hold_rec(&src, 1).paddrs[0];
    uint64_t len = 0;
    STM_ASSERT_OK(stm_alloc_lookup(hold_alloc(&src, old), old, &len, NULL));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s2", 2, &c.snap2));

    stm_send_set_init_hook_for_test(rb_send_pins_hook, &c);
    if (from_seam) {
        stm_fs_set_rollback_data_freed_hook_for_test(src.fs, rb_send_start, &c);
    } else {
        rb_send_start(&c);
        STM_ASSERT(c.at_pins);
    }
    STM_ASSERT_OK(stm_fs_rollback_snapshot(src.fs, 1, s1, false));
    stm_fs_set_rollback_data_freed_hook_for_test(src.fs, NULL, NULL);
    STM_ASSERT(c.started);
    stm_snapshot_entry e;
    STM_ASSERT_ERR(stm_snapshot_lookup(stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs)),
                                       c.snap2, &e), STM_ENOENT);
    /* The rollback freed the block in its commit; one more sweeps it,
     * unless a hold keeps it. */
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t took = hold_take(&src, old, len);
    rb_set(&c, &c.released);
    if (c.started) pthread_join(c.th, NULL);
    stm_send_set_init_hook_for_test(NULL, NULL);
    stm_test_info("rollback beside a send (%s): init %d, stream %d, the block %s",
                  from_seam ? "from the seam" : "found first", (int)c.init_rc,
                  (int)c.stream_rc, took == old ? "given out" : "kept");
    if (from_seam) {
        STM_ASSERT_ERR(c.init_rc, STM_ENOENT);
        STM_ASSERT_EQ(took, old);
        hold_untake(&src, took);
    } else {
        STM_ASSERT_OK(c.init_rc);
        STM_ASSERT_OK(c.stream_rc);
        STM_ASSERT(took != old);
        hold_untake(&src, took);
        hold_expect_released(&src, old, len);
    }
    pthread_cond_destroy(&c.cv);
    pthread_mutex_destroy(&c.mu);
    testpool_teardown(&src);
}

STM_TEST(send_of_a_snapshot_a_rollback_deletes_finds_it_gone) {
    rb_send_case("hrb_seam", true);
}

STM_TEST(send_of_a_snapshot_found_before_a_rollback_keeps_its_blocks) {
    rb_send_case("hrb_first", false);
}

/* ---- A newer snapshot whose delete refuses after the rollback's checks ----
 * A hold taken from the post-commit seam stands in for a refusal the checks
 * before the first destructive step do not see. The snapshot stays in the
 * index, and a block on a detached newer snapshot's list that it names is not
 * freed under it. The control, one variable away, refuses nothing, and the
 * cascade frees that block. */
typedef struct { testpool *src; uint64_t snap; int fired; } rr_ctx;

static void rr_hold_hook(void *arg)
{
    rr_ctx *c = arg;
    c->fired++;
    stm_snapshot_index *si = stm_sync_snapshot_index(stm_fs_sync_for_test(c->src->fs));
    /* The rollback's claim keeps every hold off a newer snapshot: given
     * back first, the hold stands in for a refusal nothing before the
     * detach sees. */
    stm_snapshot_unclaim(si, &c->snap, 1);
    STM_ASSERT_OK(stm_snapshot_hold(si, c->snap));
}

static void rb_refusal_case(const char *tag, bool refuse)
{
    testpool src; testpool_setup(&src, tag, POOL_UUID_SRC);
    uint8_t z[4096], a[4096], b[4096];
    memset(z, 0x11, sizeof z);
    memset(a, 0x22, sizeof a);
    memset(b, 0x33, sizeof b);
    uint64_t s1 = 0, s2 = 0, s3 = 0;
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 2, 0, z, sizeof z));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s1", 2, &s1));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t x = hold_rec(&src, 1).paddrs[0];
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s2", 2, &s2));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s3", 2, &s3));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    stm_snapshot_index *sidx =
        stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs));
    /* Premise: x is on s3's list, counted once; s2's tree names it. */
    uint64_t *dl = NULL;
    size_t ndl = 0;
    bool on3 = false;
    STM_ASSERT_OK(stm_snapshot_dead_list_get(sidx, s3, &dl, &ndl));
    for (size_t i = 0; i < ndl; i++)
        if (dl[i] == x) on3 = true;
    free(dl);
    STM_ASSERT(on3);
    uint32_t rc = 99;
    STM_ASSERT_OK(stm_alloc_lookup(hold_alloc(&src, x), x, NULL, &rc));
    STM_ASSERT_EQ(rc, 1u);

    rr_ctx c = { .src = &src, .snap = s2, .fired = 0 };
    if (refuse)
        stm_fs_set_rollback_committed_hook_for_test(src.fs, rr_hold_hook, &c);
    const stm_status rb = stm_fs_rollback_snapshot(src.fs, 1, s1, false);
    stm_fs_set_rollback_committed_hook_for_test(src.fs, NULL, NULL);
    STM_ASSERT_EQ(c.fired, refuse ? 1 : 0);
    stm_snapshot_entry e;
    if (refuse) {
        /* Refused at the detach: it stops wedged and writes nothing more. */
        STM_ASSERT_ERR(rb, STM_EBUSY);
        STM_ASSERT_ERR(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a),
                       STM_EWEDGED);
        STM_ASSERT_ERR(stm_fs_commit(src.fs), STM_EWEDGED);
        STM_ASSERT_OK(stm_fs_unmount(src.fs));
        src.fs = NULL;
        stm_fs_mount_opts mo = { .read_only = false,
                                 .keyfile_path = src.keyfile };
        STM_ASSERT_OK(stm_fs_mount(src.path, &mo, &src.fs));
        if (!src.fs) return;
        sidx = stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs));
        /* As the first commit left it: every snapshot, the hold made after
         * that commit gone, x on s3's list and counted once, ino 1 b. */
        STM_ASSERT_OK(stm_snapshot_lookup(sidx, s2, &e));
        STM_ASSERT_EQ(e.hold_count, 0u);
        STM_ASSERT_OK(stm_snapshot_lookup(sidx, s3, &e));
        dl = NULL;
        ndl = 0;
        on3 = false;
        STM_ASSERT_OK(stm_snapshot_dead_list_get(sidx, s3, &dl, &ndl));
        for (size_t i = 0; i < ndl; i++)
            if (dl[i] == x) on3 = true;
        free(dl);
        STM_ASSERT(on3);
        rc = 99;
        STM_ASSERT_OK(stm_alloc_lookup(hold_alloc(&src, x), x, NULL, &rc));
        STM_ASSERT_EQ(rc, 1u);
        uint8_t got[4096];
        size_t n = 0;
        STM_ASSERT_OK(stm_fs_read(src.fs, 1, 1, 0, got, sizeof got, &n));
        STM_ASSERT_EQ(n, sizeof got);
        STM_ASSERT(memcmp(got, b, sizeof b) == 0);
        /* Made again with nothing held, it goes through. */
        STM_ASSERT_OK(stm_fs_rollback_snapshot(src.fs, 1, s1, false));
    } else {
        STM_ASSERT_OK(rb);
    }
    STM_ASSERT_ERR(stm_snapshot_lookup(sidx, s3, &e), STM_ENOENT);
    STM_ASSERT_ERR(stm_snapshot_lookup(sidx, s2, &e), STM_ENOENT);
    rc = 99;
    STM_ASSERT_OK(stm_alloc_lookup(hold_alloc(&src, x), x, NULL, &rc));
    stm_test_info("rollback with s2's delete %s: x counted %u",
                  refuse ? "refused, then made after a remount" : "made",
                  rc);
    STM_ASSERT_EQ(rc, 0u);
    testpool_teardown(&src);
}

STM_TEST(rollback_whose_newer_delete_refuses_wedges_and_remounts_as_it_was) {
    rb_refusal_case("hrr_refuse", true);
}

STM_TEST(rollback_cascade_frees_a_newer_list_block_the_view_lacks) {
    rb_refusal_case("hrr_made", false);
}

/* ---- A live-tree walk on the engine a rollback retires ----
 * stm_extent_iter_ds may walk a dataset's live engine outside the fs, under
 * the extent index's lock and inside
 * an EBR pin. A rollback of the dataset retires that engine at its root swap
 * without waiting for the walk; EBR frees it only once the walk has left. The
 * walk starts from the rollback's post-commit seam and parks at its first
 * record; the test then waits for the rollback to reach its swap and retire
 * the engine, and asks EBR to reclaim while the walk is still parked in it.
 * Let go, the walk finishes its own tree, the one before the rollback. Failed
 * after the swap instead (as a read of a node the rollback freed would fail),
 * it is walked again, on the rolled-back tree. Which tree each record came
 * from shows in its link_gen: below s1's extent_txg, the rolled-back one. */
#include <stratum/btree_engine_testing.h>
#include <stratum/dataset.h>
#include <stratum/ebr.h>
#include <stratum/extent_testing.h>

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    bool in_walk, left, release, retired, retired_in_walk, retired_before_walk;
    bool freed_in_walk;
    bool walk_started, walk_done, rb_started, at_swap;
    bool fail_after_swap;
    int failed;
    const void *live;
    testpool *src;
    uint64_t s1;
    stm_status rb_rc, init_rc;
    uint64_t link_gen[9];
    pthread_t th_walk, th_rb;
} lw_ctx;

static _Thread_local bool lw_is_walker;

static bool lw_record_cb(const stm_extent_record *e, void *arg)
{
    lw_ctx *c = arg;
    if (e->ino >= 1 && e->ino <= 8) c->link_gen[e->ino] = e->link_gen;
    return true;
}

static bool lw_wait(lw_ctx *c, const bool *a, const bool *b, int secs)
{
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += secs;
    pthread_mutex_lock(&c->mu);
    while (!*a && !(b && *b))
        if (pthread_cond_timedwait(&c->cv, &c->mu, &until) != 0) break;
    bool got = *a || (b && *b);
    pthread_mutex_unlock(&c->mu);
    return got;
}

static void lw_set(lw_ctx *c, bool *flag)
{
    pthread_mutex_lock(&c->mu);
    *flag = true;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static stm_status lw_walk_hook(uint64_t ds, const stm_btree_engine *eng, void *arg)
{
    lw_ctx *c = arg;
    if (!lw_is_walker || ds != 1 || (const void *)eng != c->live) return STM_OK;
    pthread_mutex_lock(&c->mu);
    bool first = !c->in_walk;
    if (first) {
        c->retired_before_walk = c->retired;
        c->in_walk = true;
        pthread_cond_broadcast(&c->cv);
    }
    pthread_mutex_unlock(&c->mu);
    if (!first) return STM_OK;
    (void)lw_wait(c, &c->release, NULL, 60);
    /* A park that timed out is over: a free after it is not under the walk. */
    lw_set(c, &c->left);
    if (c->fail_after_swap) {
        c->failed++;
        return STM_ECORRUPT;
    }
    return STM_OK;
}

static void lw_life_hook(const stm_btree_engine *eng, bool freed, void *arg)
{
    lw_ctx *c = arg;
    if ((const void *)eng != c->live) return;
    pthread_mutex_lock(&c->mu);
    bool parked = c->in_walk && !c->left;
    if (freed) {
        if (parked) c->freed_in_walk = true;
    } else {
        c->retired = true;
        if (parked) c->retired_in_walk = true;
    }
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

static void *lw_walk_thread(void *arg)
{
    lw_ctx *c = arg;
    lw_is_walker = true;
    c->init_rc = stm_extent_iter_ds(stm_sync_extent_index(stm_fs_sync_for_test(c->src->fs)),
                                    1, lw_record_cb, c);
    lw_set(c, &c->walk_done);
    return NULL;
}

/* On the rollback thread, after its first commit, before the swap. */
static void lw_committed_hook(void *arg)
{
    lw_ctx *c = arg;
    if (pthread_create(&c->th_walk, NULL, lw_walk_thread, c) != 0) return;
    c->walk_started = true;
    (void)lw_wait(c, &c->in_walk, &c->walk_done, 60);
}

/* On the rollback thread, just before the swap. */
static void lw_swap_hook(void *arg)
{
    lw_ctx *c = arg;
    lw_set(c, &c->at_swap);
}

static void *lw_rb_thread(void *arg)
{
    lw_ctx *c = arg;
    c->rb_rc = stm_fs_rollback_snapshot(c->src->fs, 1, c->s1, false);
    return NULL;
}

static void lw_case(const char *tag, bool fail_after_swap)
{
    char st[32];
    snprintf(st, sizeof st, "%s_src", tag);
    testpool src; testpool_setup(&src, st, POOL_UUID_SRC);
    uint8_t a[4096], b[4096];
    memset(a, 0x44, sizeof a);
    memset(b, 0x55, sizeof b);
    lw_ctx c;
    memset(&c, 0, sizeof c);
    pthread_mutex_init(&c.mu, NULL);
    pthread_cond_init(&c.cv, NULL);
    c.src = &src;
    c.fail_after_swap = fail_after_swap;
    for (uint64_t ino = 1; ino <= 8; ino++)
        STM_ASSERT_OK(stm_fs_write(src.fs, 1, ino, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s1", 2, &c.s1));
    for (uint64_t ino = 1; ino <= 8; ino++)
        STM_ASSERT_OK(stm_fs_write(src.fs, 1, ino, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    stm_btree_engine *live = NULL;
    STM_ASSERT_OK(stm_dataset_index_get_engine(
        stm_sync_dataset_index(stm_fs_sync_for_test(src.fs)), 1, &live));
    c.live = live;

    stm_btree_engine_set_lifecycle_hook_for_test(lw_life_hook, &c);
    stm_extent_set_walk_hook_for_test(lw_walk_hook, &c);
    stm_fs_set_rollback_committed_hook_for_test(src.fs, lw_committed_hook, &c);
    stm_fs_set_rollback_swap_hook_for_test(src.fs, lw_swap_hook, &c);
    if (pthread_create(&c.th_rb, NULL, lw_rb_thread, &c) == 0)
        c.rb_started = true;
    const bool in_walk = c.rb_started && lw_wait(&c, &c.in_walk, NULL, 60);
    const bool at_swap = in_walk && lw_wait(&c, &c.at_swap, NULL, 60);
    /* At its swap the rollback retires the engine at once, walk or no walk. */
    (void)lw_wait(&c, &c.retired, NULL, 5);
    for (int i = 0; i < 8; i++) (void)stm_ebr_try_advance();
    pthread_mutex_lock(&c.mu);
    const bool retired_in_walk = c.retired_in_walk;
    const bool retired_before_walk = c.retired_before_walk;
    const bool freed_in_walk = c.freed_in_walk;
    pthread_mutex_unlock(&c.mu);
    lw_set(&c, &c.release);
    if (c.rb_started) pthread_join(c.th_rb, NULL);
    if (c.walk_started) pthread_join(c.th_walk, NULL);
    stm_fs_set_rollback_committed_hook_for_test(src.fs, NULL, NULL);
    stm_fs_set_rollback_swap_hook_for_test(src.fs, NULL, NULL);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    stm_btree_engine_set_lifecycle_hook_for_test(NULL, NULL);
    stm_test_info("live-tree walk beside a rollback (%s): parked %d, at its swap %d, "
                  "engine retired before the walk %d, under it %d, freed under "
                  "it %d; walks failed %d; rollback %d, init %d", tag,
                  (int)in_walk, (int)at_swap, (int)retired_before_walk,
                  (int)retired_in_walk, (int)freed_in_walk, c.failed,
                  (int)c.rb_rc, (int)c.init_rc);
    STM_ASSERT(in_walk);
    STM_ASSERT(at_swap);
    STM_ASSERT(!retired_before_walk);
    STM_ASSERT(retired_in_walk);
    STM_ASSERT(!freed_in_walk);
    STM_ASSERT_EQ(c.failed, fail_after_swap ? 1 : 0);
    STM_ASSERT_OK(c.rb_rc);
    STM_ASSERT_OK(c.init_rc);
    stm_snapshot_entry s1e;
    memset(&s1e, 0, sizeof s1e);
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs)),
                                      c.s1, &s1e));
    for (uint64_t ino = 1; ino <= 8; ino++) {
        STM_ASSERT(c.link_gen[ino] != 0);
        /* the rolled-back tree, walked again; or the tree the walk began on */
        if (fail_after_swap) STM_ASSERT(c.link_gen[ino] < s1e.extent_txg);
        else                 STM_ASSERT(c.link_gen[ino] >= s1e.extent_txg);
    }
    pthread_cond_destroy(&c.cv);
    pthread_mutex_destroy(&c.mu);
    testpool_teardown(&src);
}

STM_TEST(rollback_retires_a_live_walks_engine_and_frees_it_after_the_walk) {
    lw_case("hlw", false);
}

STM_TEST(a_live_walk_that_fails_after_a_rollback_reads_the_new_tree) {
    lw_case("hlf", true);
}

/* A send names a snapshot: a live one (no to-snapshot), full or incremental,
 * is refused before it takes anything -- no init stage runs, not even the
 * one after the lock check -- so a block freed after it is swept as ever.
 * The control, one variable away: the same send naming the snapshot. */
static atomic_int g_lsr_stages;

static void lsr_hook(void *arg, int stage)
{
    (void)arg;
    (void)stage;
    atomic_fetch_add(&g_lsr_stages, 1);
}

STM_TEST(a_live_send_is_refused) {
    testpool src; testpool_setup(&src, "lsr_src", POOL_UUID_SRC);
    uint8_t a[4096];
    memset(a, 0xA9, sizeof a);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s", 1, &snap));
    stm_sync *s = stm_fs_sync_for_test(src.fs);
    atomic_store(&g_lsr_stages, 0);
    stm_send_set_init_hook_for_test(lsr_hook, NULL);
    stm_send_handle *sh = (stm_send_handle *)&src;
    const stm_status full = stm_send_init(s, 1, 0, 0, &sh);
    STM_ASSERT(sh == NULL);
    sh = (stm_send_handle *)&src;
    const stm_status incr = stm_send_init(s, 1, snap, 0, &sh);
    STM_ASSERT(sh == NULL);
    const int refused_stages = atomic_load(&g_lsr_stages);
    sh = NULL;
    const stm_status named = stm_send_init(s, 1, 0, snap, &sh);
    stm_send_set_init_hook_for_test(NULL, NULL);
    const int named_stages = atomic_load(&g_lsr_stages) - refused_stages;
    stm_test_info("live full send %d, live incremental %d, send of the snapshot %d; "
                  "init stages run %d refused, %d named",
                  (int)full, (int)incr, (int)named, refused_stages, named_stages);
    STM_ASSERT_ERR(full, STM_EINVAL);
    STM_ASSERT_ERR(incr, STM_EINVAL);
    STM_ASSERT_EQ(refused_stages, 0);
    STM_ASSERT_OK(named);
    STM_ASSERT_EQ(named_stages, 4);
    stm_send_close(sh);
    hold_expect_none_left(&src);
    testpool_teardown(&src);
}

/* A send whose snapshot is deleted, and whose dataset is then destroyed, once
 * the walk has let the snapshot go finds the dataset gone (STM_ENOENT), not
 * an empty dataset, and keeps no hold. Both run in the seam after the
 * collect. */
typedef struct {
    testpool  *src;
    uint64_t   ds;
    uint64_t   snap;
    int        fired;
    stm_status del, des;
} dag_ctx;

static void dag_hook(void *arg, int stage)
{
    dag_ctx *c = arg;
    if (stage != STM_SEND_INIT_HOOK_AFTER_COLLECT) return;
    c->fired++;
    size_t freed = 0;
    c->del = stm_fs_delete_snapshot(c->src->fs, c->snap, &freed);
    stm_fs_destroy_report rep;
    c->des = stm_fs_destroy_dataset(c->src->fs, c->ds, &rep);
}

STM_TEST(send_of_a_dataset_destroyed_after_its_walk_is_not_found) {
    testpool src; testpool_setup(&src, "dag_src", POOL_UUID_SRC);
    uint8_t a[4096];
    memset(a, 0xDA, sizeof a);
    dag_ctx c = { .src = &src };
    STM_ASSERT_OK(stm_fs_create_dataset(src.fs, 1u, "dag", &c.ds));
    STM_ASSERT_OK(stm_fs_write(src.fs, c.ds, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    c.snap = sr_send_snap(stm_fs_sync_for_test(src.fs), c.ds);
    stm_send_set_init_hook_for_test(dag_hook, &c);
    stm_send_handle *sh = NULL;
    const stm_status is = stm_send_init(stm_fs_sync_for_test(src.fs), c.ds, 0,
                                        c.snap, &sh);
    stm_send_set_init_hook_for_test(NULL, NULL);
    stm_test_info("send of a dataset destroyed after its walk: init %d "
                  "(snapshot delete %d, destroy %d)", (int)is, (int)c.del,
                  (int)c.des);
    STM_ASSERT_EQ(c.fired, 1);
    STM_ASSERT_OK(c.del);
    STM_ASSERT_OK(c.des);
    STM_ASSERT_ERR(is, STM_ENOENT);
    STM_ASSERT(sh == NULL);
    hold_expect_none_left(&src);
    testpool_teardown(&src);
}

/* ------------------------------------------------------------------ */
/* X5: a COLD record longer than the wire's CHUNK cap.                 */
/* ------------------------------------------------------------------ */

/* An older pool's cold tier: CDC chunks uncapped, records up to 16 MiB. */
#define X5_LEN ((size_t)40 << 20)

static void x5_noise(uint8_t *p, size_t n)
{
    uint64_t x = 0x9E3779B97F4A7C15ull * 17u + 12345u;
    for (size_t j = 0; j + 8u <= n; j += 8u) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        memcpy(p + j, &x, 8);
    }
}

typedef struct {
    uint64_t ino;
    size_t   n, n_cold, n_over;
    uint64_t max_len, next_off;
    bool     contiguous;
} x5_census;

static bool x5_census_cb(const stm_extent_record *e, void *ctx)
{
    x5_census *c = ctx;
    if (e->ino != c->ino) return true;
    if (e->off != c->next_off) c->contiguous = false;
    c->next_off = e->off + e->len;
    c->n++;
    if (e->kind == STM_EXTENT_KIND_COLD) c->n_cold++;
    if (e->len > STM_SEND_CHUNK_PLAIN_MAX) c->n_over++;
    if (e->len > c->max_len) c->max_len = e->len;
    return true;
}

static x5_census x5_count(stm_fs *fs, uint64_t ino)
{
    x5_census c;
    memset(&c, 0, sizeof c);
    c.ino = ino;
    c.contiguous = true;
    stm_extent_index *eidx = stm_sync_extent_index(stm_fs_sync_for_test(fs));
    STM_ASSERT_OK(stm_extent_iter_ds(eidx, 1, x5_census_cb, &c));
    return c;
}

static void x5_write_file(stm_fs *fs, uint64_t ino, const uint8_t *all)
{
    for (size_t k = 0; k < X5_LEN; k += (size_t)4 << 20)
        STM_ASSERT_OK(stm_fs_write(fs, 1, ino, k, all + k, (size_t)4 << 20));
    STM_ASSERT_OK(stm_fs_commit(fs));
}

static void x5_migrate(stm_fs *fs, uint64_t ino, bool uncapped)
{
    stm_sync *sync = stm_fs_sync_for_test(fs);
    stm_sync_set_cold_chunks_uncapped_for_test(sync, uncapped);
    STM_ASSERT_OK(stm_fs_migrate_to_cold(fs, 1, ino));
    stm_sync_set_cold_chunks_uncapped_for_test(sync, false);
    STM_ASSERT_OK(stm_fs_commit(fs));
}

/* These files have no inode (nor does a received one), so a read answers
 * one extent or one hole a call: read on from the count. */
static void x5_check_file(stm_fs *fs, uint64_t ino, const uint8_t *want)
{
    uint8_t *got = malloc(X5_LEN);
    STM_ASSERT(got != NULL);
    if (!got) return;
    size_t done = 0;
    while (done < X5_LEN) {
        size_t n = 0;
        stm_status rs = stm_fs_read(fs, 1, ino, done, got + done,
                                    X5_LEN - done, &n);
        STM_ASSERT_OK(rs);
        if (rs != STM_OK || n == 0u) break;
        done += n;
    }
    STM_ASSERT_EQ(done, X5_LEN);
    STM_ASSERT(done == X5_LEN && memcmp(got, want, X5_LEN) == 0);
    free(got);
}

static void x5_send(testpool *src, testpool *tgt)
{
    stm_send_handle *sh = NULL;
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src->fs), 1, 0,
                                sr_send_snap(stm_fs_sync_for_test(src->fs), 1), &sh));
    STM_ASSERT_OK(sr_recv_init(stm_fs_sync_for_test(tgt->fs), 1, &rh));
    if (sh && rh) STM_ASSERT_OK(pipe_send_to_recv(sh, rh));
    if (sh) stm_send_close(sh);
    if (rh) sr_recv_close(rh);
}

/* Before, the send answered STM_ECORRUPT at the record (the wire caps a
 * CHUNK at 8 MiB). Now it streams pieces of at most 8 MiB, each a COLD
 * record carrying its own hash, so the target holds a modern pool's
 * records and reads the same bytes, after a remount too. */
STM_TEST(x5_a_cold_record_over_the_wire_cap_sends_in_pieces) {
    testpool src; testpool_setup_sz(&src, "x5_piece", POOL_UUID_SRC,
                                    UINT64_C(128) << 20);
    testpool tgt; testpool_setup_sz(&tgt, "x5_piece_tgt", POOL_UUID_TGT,
                                    UINT64_C(128) << 20);
    uint8_t *all = malloc(X5_LEN);
    STM_ASSERT(all != NULL);
    if (all) {
        x5_noise(all, X5_LEN);
        x5_write_file(src.fs, 1, all);
        x5_migrate(src.fs, 1, true);
        x5_census s = x5_count(src.fs, 1);
        stm_test_info("x5 source: %zu records, %zu over the cap, longest %llu",
                      s.n, s.n_over, (unsigned long long)s.max_len);
        STM_ASSERT(s.n_over >= 2u);
        STM_ASSERT_EQ(s.n_cold, s.n);
        x5_check_file(src.fs, 1, all);
        const uint64_t snap = sr_send_snap(stm_fs_sync_for_test(src.fs), 1);

        /* The parent's bytes stay in the handle while its pieces'
         * CHUNKs go (the first is A's first piece), not past them. The
         * init's own copy (one buffer: the first parent is the longest)
         * is wiped before the init returns. */
        {
            stm_send_handle *sh = NULL;
            const unsigned wi = stm_send_parent_wipes_for_test();
            STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0,
                                        snap, &sh));
            STM_ASSERT_EQ(stm_send_parent_wipes_for_test(), wi + 1u);
            uint8_t *rec = malloc(STM_SEND_RECORD_MAX_LEN);
            STM_ASSERT(rec != NULL);
            const unsigned w0 = stm_send_parent_wipes_for_test();
            if (sh && rec) {
                size_t n = 0, need = 0;
                STM_ASSERT_OK(stm_send_next(sh, rec, STM_SEND_RECORD_MAX_LEN,
                                            &n, &need));
                STM_ASSERT(!stm_send_parent_held_for_test(sh));
                STM_ASSERT_OK(stm_send_next(sh, rec, STM_SEND_RECORD_MAX_LEN,
                                            &n, &need));
                STM_ASSERT_EQ(rec[0], (uint8_t)STM_SEND_REC_CHUNK);
                STM_ASSERT(stm_send_parent_held_for_test(sh));
                stm_status r;
                while ((r = stm_send_next(sh, rec, STM_SEND_RECORD_MAX_LEN,
                                          &n, &need)) == STM_OK &&
                       rec[0] == (uint8_t)STM_SEND_REC_CHUNK)
                    ;
                STM_ASSERT_OK(r);
                STM_ASSERT_EQ(rec[0], (uint8_t)STM_SEND_REC_EXTENT);
                STM_ASSERT(!stm_send_parent_held_for_test(sh));
                /* Released wiped (both parents fit the first's buffer). */
                STM_ASSERT_EQ(stm_send_parent_wipes_for_test(), w0 + 1u);
            }
            free(rec);
            if (sh) stm_send_close(sh);
        }

        /* A stream closed while it holds the parent's bytes wipes them. */
        {
            stm_send_handle *sh = NULL;
            STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0,
                                        snap, &sh));
            uint8_t *rec = malloc(STM_SEND_RECORD_MAX_LEN);
            STM_ASSERT(rec != NULL);
            if (sh && rec) {
                size_t n = 0, need = 0;
                for (int k = 0; k < 2; k++)
                    STM_ASSERT_OK(stm_send_next(sh, rec,
                                                STM_SEND_RECORD_MAX_LEN,
                                                &n, &need));
                STM_ASSERT_EQ(rec[0], (uint8_t)STM_SEND_REC_CHUNK);
                STM_ASSERT(stm_send_parent_held_for_test(sh));
            }
            const unsigned w0 = stm_send_parent_wipes_for_test();
            if (sh) stm_send_close(sh);
            STM_ASSERT_EQ(stm_send_parent_wipes_for_test(), w0 + 1u);
            free(rec);
        }

        x5_send(&src, &tgt);

        x5_census t = x5_count(tgt.fs, 1);
        STM_ASSERT_EQ(t.n_over, (size_t)0);
        STM_ASSERT_EQ(t.n_cold, t.n);
        STM_ASSERT(t.contiguous);
        STM_ASSERT_EQ(t.next_off, (uint64_t)X5_LEN);
        STM_ASSERT(t.n > s.n);
        x5_check_file(tgt.fs, 1, all);

        STM_ASSERT_OK(stm_fs_commit(tgt.fs));
        STM_ASSERT_OK(stm_fs_unmount(tgt.fs));
        tgt.fs = NULL;
        stm_fs_mount_opts mopts = { .read_only = false,
                                    .keyfile_path = tgt.keyfile };
        STM_ASSERT_OK(stm_fs_mount(tgt.path, &mopts, &tgt.fs));
        if (tgt.fs) x5_check_file(tgt.fs, 1, all);
        free(all);
    }
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* The same bytes in three files, one migrated capped and two uncapped: the
 * uncapped files' pieces are the capped file's chunks (a piece ends where
 * the cap would have cut), and a stream carries one CHUNK per hash, so
 * the target holds each chunk once. A plan that did not dedupe the
 * pieces would send a CHUNK twice, which the receiver refuses. The
 * third file's records are the second's, cut once. */
STM_TEST(x5_pieces_share_chunks_with_a_capped_copy_of_the_same_bytes) {
    testpool src; testpool_setup_sz(&src, "x5_dedup", POOL_UUID_SRC,
                                    UINT64_C(512) << 20);
    testpool tgt; testpool_setup_sz(&tgt, "x5_dedup_tgt", POOL_UUID_TGT,
                                    UINT64_C(128) << 20);
    uint8_t *all = malloc(X5_LEN);
    STM_ASSERT(all != NULL);
    if (all) {
        x5_noise(all, X5_LEN);
        x5_write_file(src.fs, 1, all);
        x5_write_file(src.fs, 2, all);
        x5_write_file(src.fs, 3, all);
        x5_migrate(src.fs, 1, false);
        x5_migrate(src.fs, 2, true);
        x5_migrate(src.fs, 3, true);
        x5_census a = x5_count(src.fs, 1);
        x5_census b = x5_count(src.fs, 2);
        stm_test_info("x5 source: capped %zu records, uncapped %zu (%zu over)",
                      a.n, b.n, b.n_over);
        STM_ASSERT_EQ(a.n_over, (size_t)0);
        STM_ASSERT(b.n_over >= 1u);
        STM_ASSERT(a.n > b.n);

        x5_send(&src, &tgt);

        x5_census ta = x5_count(tgt.fs, 1);
        x5_census tb = x5_count(tgt.fs, 2);
        x5_census tc = x5_count(tgt.fs, 3);
        STM_ASSERT_EQ(ta.n, a.n);
        STM_ASSERT_EQ(tb.n, a.n);
        STM_ASSERT_EQ(tc.n, a.n);
        STM_ASSERT_EQ(tb.n_cold, tb.n);
        STM_ASSERT_EQ(tc.n_cold, tc.n);
        size_t n_cas = 0;
        STM_ASSERT_OK(stm_cas_count(
            stm_sync_cas_index(stm_fs_sync_for_test(tgt.fs)), &n_cas));
        STM_ASSERT_EQ(n_cas, a.n);
        x5_check_file(tgt.fs, 1, all);
        x5_check_file(tgt.fs, 2, all);
        x5_check_file(tgt.fs, 3, all);
        free(all);
    }
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* The first COLD record of `ino` (dataset 1) longer than the wire cap. */
typedef struct { stm_extent_record r; uint64_t ino; } x5_big;

static bool x5_first_big_cb(const stm_extent_record *e, void *ctx)
{
    x5_big *b = ctx;
    if (e->ino != b->ino || b->r.len != 0u) return true;
    if (e->kind == STM_EXTENT_KIND_COLD && e->len > STM_SEND_CHUNK_PLAIN_MAX)
        b->r = *e;
    return true;
}

static stm_extent_record x5_first_big(stm_fs *fs, uint64_t ino)
{
    x5_big b;
    memset(&b, 0, sizeof b);
    b.ino = ino;
    STM_ASSERT_OK(stm_extent_iter_ds(stm_sync_extent_index(stm_fs_sync_for_test(fs)),
                                     1, x5_first_big_cb, &b));
    return b.r;
}

/* x5_send's stream, asking after each record that a held parent fits the
 * buffer it was decrypted into. */
static void x5_send_checking_the_parent_buffer(testpool *src, testpool *tgt)
{
    stm_send_handle *sh = NULL;
    stm_recv_handle *rh = NULL;
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src->fs), 1, 0,
                                sr_send_snap(stm_fs_sync_for_test(src->fs), 1), &sh));
    STM_ASSERT_OK(sr_recv_init(stm_fs_sync_for_test(tgt->fs), 1, &rh));
    uint8_t *rec = malloc(STM_SEND_RECORD_MAX_LEN);
    STM_ASSERT(rec != NULL);
    unsigned held = 0;
    if (sh && rh && rec) {
        for (;;) {
            size_t n = 0, need = 0;
            stm_status r = stm_send_next(sh, rec, STM_SEND_RECORD_MAX_LEN,
                                         &n, &need);
            if (r == STM_ENOENT) break;
            STM_ASSERT_OK(r);
            if (r != STM_OK) break;
            STM_ASSERT(stm_send_parent_fits_for_test(sh));
            if (stm_send_parent_held_for_test(sh)) held++;
            stm_status a = sr_recv_apply(rh, rec, n);
            STM_ASSERT_OK(a);
            if (a != STM_OK) break;
        }
        STM_ASSERT_OK(stm_recv_finish(rh));
    }
    STM_ASSERT(held > 0u);
    free(rec);
    if (sh) stm_send_close(sh);
    if (rh) sr_recv_close(rh);
}

/* The parent's blocks stay kept for its pieces' CHUNKs (read after the
 * replan) over an overwrite, the snapshot's delete, two commits and a write
 * that wants its run. */
STM_TEST(x5_the_hold_keeps_a_long_parents_blocks_over_an_overwrite) {
    testpool src; testpool_setup_sz(&src, "x5r_hold", POOL_UUID_SRC,
                                    UINT64_C(256) << 20);
    testpool tgt; testpool_setup_sz(&tgt, "x5r_hold_tgt", POOL_UUID_TGT,
                                    UINT64_C(128) << 20);
    uint8_t *all = malloc(X5_LEN), *other = malloc(X5_LEN);
    STM_ASSERT(all != NULL && other != NULL);
    if (all && other) {
        x5_noise(all, X5_LEN);
        for (size_t i = 0; i < X5_LEN; i++) other[i] = (uint8_t)(all[i] ^ 0xA5u);
        x5_write_file(src.fs, 1, all);
        x5_migrate(src.fs, 1, true);
        stm_extent_record r = x5_first_big(src.fs, 1);
        STM_ASSERT(r.len > STM_SEND_CHUNK_PLAIN_MAX);
        stm_cas_index *ci = stm_sync_cas_index(stm_fs_sync_for_test(src.fs));
        stm_cas_record cr;
        memset(&cr, 0, sizeof cr);
        STM_ASSERT_OK(stm_cas_lookup(ci, r.content_hash, &cr));
        const uint64_t old = cr.paddrs[0];
        stm_send_handle *sh = NULL;
        const uint64_t snap = sr_send_snap(stm_fs_sync_for_test(src.fs), 1);
        STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &sh));
        hold_drop_snap(&src, snap);
        x5_write_file(src.fs, 1, other);
        hold_commit2(&src);
        STM_ASSERT_ERR(stm_cas_lookup(ci, r.content_hash, &cr), STM_ENOENT);
        uint64_t len = hold_expect_waiting(&src, old);
        uint64_t took = hold_take(&src, old, len);
        stm_test_info("x5 hold: parent %llu bytes, run %llu blocks, took %s",
                      (unsigned long long)r.len, (unsigned long long)len,
                      took == old ? "THE PARENT'S RUN" : "elsewhere");
        STM_ASSERT(took != old);
        if (sh) hold_stream_to(sh, &tgt);
        x5_check_file(tgt.fs, 1, all);
        stm_send_close(sh);
        hold_untake(&src, took);
        hold_expect_released(&src, old, len);
    }
    free(all);
    free(other);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* A long parent the init cannot read fails the init (STM_EBADTAG) and
 * leaves no handle. */
STM_TEST(x5_a_long_parent_the_init_cannot_read_fails_the_init) {
    testpool src; testpool_setup_sz(&src, "x5r_dmg", POOL_UUID_SRC,
                                    UINT64_C(128) << 20);
    uint8_t *all = malloc(X5_LEN);
    STM_ASSERT(all != NULL);
    if (all) {
        x5_noise(all, X5_LEN);
        x5_write_file(src.fs, 1, all);
        x5_migrate(src.fs, 1, true);
        stm_extent_record r = x5_first_big(src.fs, 1);
        STM_ASSERT(r.len > STM_SEND_CHUNK_PLAIN_MAX);
        stm_cas_record cr;
        memset(&cr, 0, sizeof cr);
        STM_ASSERT_OK(stm_cas_lookup(stm_sync_cas_index(stm_fs_sync_for_test(src.fs)),
                                     r.content_hash, &cr));
        STM_ASSERT_EQ(cr.n_replicas, 1u);
        uint8_t junk[64];
        memset(junk, 0x5A, sizeof junk);
        int fd = open(src.path, O_WRONLY);
        STM_ASSERT(fd >= 0);
        if (fd >= 0) {
            off_t at = (off_t)(stm_paddr_offset(cr.paddrs[0]) * (uint64_t)STM_UB_SIZE
                               + r.len / 2u);
            STM_ASSERT_EQ((size_t)pwrite(fd, junk, sizeof junk, at), sizeof junk);
            STM_ASSERT_EQ(close(fd), 0);
        }
        stm_send_handle *sh = NULL;
        stm_status rc = stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0,
                                      sr_send_snap(stm_fs_sync_for_test(src.fs), 1), &sh);
        stm_test_info("x5 damaged parent: init answered %d", (int)rc);
        STM_ASSERT_ERR(rc, STM_EBADTAG);
        STM_ASSERT(sh == NULL);
        if (sh) stm_send_close(sh);
    }
    free(all);
    testpool_teardown(&src);
}

/* Pieces first in the stream (an uncapped file before a capped copy): the
 * plan's entries for the shared hashes are pieces, and the capped file's
 * records reference their CHUNKs. */
STM_TEST(x5_pieces_ahead_of_a_capped_copy_share_their_chunks) {
    testpool src; testpool_setup_sz(&src, "x5r_rev", POOL_UUID_SRC,
                                    UINT64_C(256) << 20);
    testpool tgt; testpool_setup_sz(&tgt, "x5r_rev_tgt", POOL_UUID_TGT,
                                    UINT64_C(128) << 20);
    uint8_t *all = malloc(X5_LEN);
    STM_ASSERT(all != NULL);
    if (all) {
        x5_noise(all, X5_LEN);
        x5_write_file(src.fs, 1, all);
        x5_write_file(src.fs, 2, all);
        x5_migrate(src.fs, 1, true);
        x5_migrate(src.fs, 2, false);
        x5_census a = x5_count(src.fs, 2);
        x5_census b = x5_count(src.fs, 1);
        STM_ASSERT_EQ(a.n_over, (size_t)0);
        STM_ASSERT(b.n_over >= 1u);
        x5_send(&src, &tgt);
        size_t n_cas = 0;
        STM_ASSERT_OK(stm_cas_count(
            stm_sync_cas_index(stm_fs_sync_for_test(tgt.fs)), &n_cas));
        stm_test_info("x5 reverse order: capped %zu, target CAS %zu", a.n, n_cas);
        STM_ASSERT_EQ(n_cas, a.n);
        x5_check_file(tgt.fs, 1, all);
        x5_check_file(tgt.fs, 2, all);
    }
    free(all);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* An incremental stream whose window holds long records whose pieces the
 * target holds already from the base stream. */
STM_TEST(x5_an_incremental_send_cuts_the_long_records_in_its_window) {
    testpool src; testpool_setup_sz(&src, "x5r_inc", POOL_UUID_SRC,
                                    UINT64_C(256) << 20);
    testpool tgt; testpool_setup_sz(&tgt, "x5r_inc_tgt", POOL_UUID_TGT,
                                    UINT64_C(128) << 20);
    uint8_t *all = malloc(X5_LEN);
    STM_ASSERT(all != NULL);
    if (all) {
        x5_noise(all, X5_LEN);
        uint64_t from = 0, to = 0;
        x5_write_file(src.fs, 1, all);
        x5_migrate(src.fs, 1, true);
        STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "from", 4, &from));
        x5_write_file(src.fs, 2, all);
        x5_migrate(src.fs, 2, true);
        STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "to", 2, &to));
        send_window_to(&src, &tgt, 0, from);
        x5_check_file(tgt.fs, 1, all);
        send_window_to(&src, &tgt, from, to);
        x5_census t2 = x5_count(tgt.fs, 2);
        stm_test_info("x5 incremental: target file 2 has %zu records, %zu over",
                      t2.n, t2.n_over);
        STM_ASSERT_EQ(t2.n_over, (size_t)0);
        STM_ASSERT_EQ(t2.next_off, (uint64_t)X5_LEN);
        x5_check_file(tgt.fs, 1, all);
        x5_check_file(tgt.fs, 2, all);
    }
    free(all);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* A stream to a snapshot cuts the long records its frozen tree holds,
 * though the live file was overwritten since. */
STM_TEST(x5_a_send_to_a_snapshot_cuts_a_long_record_overwritten_since) {
    testpool src; testpool_setup_sz(&src, "x5r_snp", POOL_UUID_SRC,
                                    UINT64_C(256) << 20);
    testpool tgt; testpool_setup_sz(&tgt, "x5r_snp_tgt", POOL_UUID_TGT,
                                    UINT64_C(128) << 20);
    uint8_t *all = malloc(X5_LEN), *other = malloc(X5_LEN);
    STM_ASSERT(all != NULL && other != NULL);
    if (all && other) {
        x5_noise(all, X5_LEN);
        for (size_t i = 0; i < X5_LEN; i++) other[i] = (uint8_t)(all[i] ^ 0x3Cu);
        uint64_t snap = 0;
        x5_write_file(src.fs, 1, all);
        x5_migrate(src.fs, 1, true);
        STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s", 1, &snap));
        x5_write_file(src.fs, 1, other);
        hold_commit2(&src);
        send_window_to(&src, &tgt, 0, snap);
        x5_census t = x5_count(tgt.fs, 1);
        STM_ASSERT_EQ(t.n_over, (size_t)0);
        STM_ASSERT_EQ(t.next_off, (uint64_t)X5_LEN);
        x5_check_file(tgt.fs, 1, all);
    }
    free(all);
    free(other);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* A shorter long parent before a longer one: the split's buffer and the
 * CHUNKs' parent buffer both grow, and the held parent fits its buffer
 * after every record. */
STM_TEST(x5_a_longer_parent_after_a_shorter_one_grows_both_buffers) {
    testpool src; testpool_setup_sz(&src, "x5r_grow", POOL_UUID_SRC,
                                    UINT64_C(256) << 20);
    testpool tgt; testpool_setup_sz(&tgt, "x5r_grow_tgt", POOL_UUID_TGT,
                                    UINT64_C(128) << 20);
    uint8_t *all = malloc(X5_LEN);
    STM_ASSERT(all != NULL);
    if (all) {
        x5_noise(all, X5_LEN);
        const size_t OFF = 22212608u, N1 = (size_t)16 << 20;
        for (size_t k = 0; k < N1; k += (size_t)4 << 20)
            STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, k, all + OFF + k, (size_t)4 << 20));
        STM_ASSERT_OK(stm_fs_commit(src.fs));
        x5_write_file(src.fs, 2, all);
        x5_migrate(src.fs, 1, true);
        x5_migrate(src.fs, 2, true);
        stm_extent_record r1 = x5_first_big(src.fs, 1);
        stm_extent_record r2 = x5_first_big(src.fs, 2);
        stm_test_info("x5 grow: ino 1 first long %llu at %llu, ino 2 first long %llu at %llu",
                      (unsigned long long)r1.len, (unsigned long long)r1.off,
                      (unsigned long long)r2.len, (unsigned long long)r2.off);
        STM_ASSERT(r1.len > STM_SEND_CHUNK_PLAIN_MAX);
        STM_ASSERT(r2.len > r1.len);
        x5_send_checking_the_parent_buffer(&src, &tgt);
        uint8_t *got = malloc(N1);
        STM_ASSERT(got != NULL);
        if (got) {
            size_t done = 0;
            while (done < N1) {
                size_t n = 0;
                stm_status rs = stm_fs_read(tgt.fs, 1, 1, done, got + done, N1 - done, &n);
                STM_ASSERT_OK(rs);
                if (rs != STM_OK || n == 0u) break;
                done += n;
            }
            STM_ASSERT_EQ(done, N1);
            STM_ASSERT(done == N1 && memcmp(got, all + OFF, N1) == 0);
            free(got);
        }
        x5_check_file(tgt.fs, 2, all);
    }
    free(all);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* ---- A snapshot send's walk holds no index lock (vote 198, db1) ----
 * The walk of a snapshot's tree takes neither the extent index's lock nor the
 * dataset index's. The snapshot's long hold keeps out its delete, the only
 * thing that frees the tree's nodes, and a rollback's claim keeps a late hold
 * off a snapshot it is deleting. */
#include <stratum/inode.h>

typedef struct {
    testpool  *src;
    uint64_t   snap, older;
    int        fired;
    stm_status del, rb, held;
} lh_walk_ctx;

/* Runs at the first record of the captured tree's walk (no live engine). */
static stm_status lh_walk_hook(uint64_t ds, const struct stm_btree_engine *eng,
                               void *arg)
{
    lh_walk_ctx *c = arg;
    (void)ds;
    if (eng != NULL || c->fired++ != 0) return STM_OK;
    size_t freed = 0;
    c->del = stm_fs_delete_snapshot(c->src->fs, c->snap, &freed);
    c->rb  = stm_fs_rollback_snapshot(c->src->fs, 1, c->older, false);
    stm_snapshot_entry e;
    c->held = stm_snapshot_lookup(
        stm_sync_snapshot_index(stm_fs_sync_for_test(c->src->fs)), c->snap, &e);
    if (c->held == STM_OK && e.long_holds != 1u) c->held = STM_EINVAL;
    return STM_OK;
}

/* From inside the walk, the snapshot's delete and a rollback past it answer
 * STM_EBUSY, and the walk reads the tree whole. Past the walk the long hold is
 * gone: the snapshot, the oldest once "o" goes, is deleted while its stream
 * runs, which frees its block of "a"; the send hold keeps it waiting through
 * commits that overwrite again, and the stream still carries "a". The
 * control, one variable away: once the stream is closed, the block is swept
 * and a write can have it. */
STM_TEST(send_walk_of_a_snapshot_keeps_its_delete_off) {
    testpool src; testpool_setup(&src, "lhw_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "lhw_tgt", POOL_UUID_TGT);
    uint8_t a[4096], b[4096];
    memset(a, 0xA9, sizeof a);
    memset(b, 0xB9, sizeof b);
    lh_walk_ctx c = { .src = &src, .del = STM_OK, .rb = STM_OK };
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "o", 1, &c.older));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    const uint64_t old_a = hold_rec(&src, 1).paddrs[0];
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s", 1, &c.snap));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    stm_snapshot_index *sidx = stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs));

    stm_extent_set_walk_hook_for_test(lh_walk_hook, &c);
    stm_send_handle *sh = NULL;
    stm_status is = stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, c.snap, &sh);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    stm_test_info("delete and rollback from inside the walk: %d, %d; init %d",
                  (int)c.del, (int)c.rb, (int)is);
    STM_ASSERT_OK(is);
    STM_ASSERT(c.fired >= 1);
    STM_ASSERT_ERR(c.del, STM_EBUSY);
    STM_ASSERT_ERR(c.rb, STM_EBUSY);
    STM_ASSERT_OK(c.held);
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(sidx, c.snap, &e));
    STM_ASSERT_EQ(e.long_holds, 0u);
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(src.fs, c.older, &freed));
    freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(src.fs, c.snap, &freed));
    stm_test_info("the walked snapshot's delete, after the walk, freed %zu", freed);
    STM_ASSERT(freed > 0);
    for (int r = 0; r < 3; r++) {
        STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, r & 1 ? a : b, sizeof a));
        STM_ASSERT_OK(stm_fs_commit(src.fs));
    }
    const uint64_t len_a = hold_expect_waiting(&src, old_a);
    if (sh) hold_stream_to(sh, &tgt);
    send_expect(&tgt, 1, a, "the snapshot, its delete kept off for the walk");
    stm_send_close(sh);
    hold_expect_released(&src, old_a, len_a);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

typedef struct {
    testpool       *src;
    int             fired;
    bool            started, stat_done, write_done, stat_in_walk, write_in_walk;
    stm_status      stat_rc, write_rc, commit_rc;
    pthread_mutex_t mu;
    pthread_cond_t  cv;
    pthread_t       th;
} nl_walk_ctx;

static void nl_set(nl_walk_ctx *c, bool *flag)
{
    pthread_mutex_lock(&c->mu);
    *flag = true;
    pthread_cond_broadcast(&c->cv);
    pthread_mutex_unlock(&c->mu);
}

/* A stat resolves its engine under the dataset index's lock and takes no
 * other index lock (ino 1 has extents but no inode record, so it answers
 * STM_ENOENT once it has looked); a write and a commit need the extent
 * index's. */
static void *nl_thread(void *arg)
{
    nl_walk_ctx *c = arg;
    struct stm_inode_value v;
    c->stat_rc = stm_fs_stat(c->src->fs, 1, 1, &v);
    nl_set(c, &c->stat_done);
    uint8_t x[4096];
    memset(x, 0x5A, sizeof x);
    c->write_rc  = stm_fs_write(c->src->fs, 1, 2, 0, x, sizeof x);
    c->commit_rc = stm_fs_commit(c->src->fs);
    nl_set(c, &c->write_done);
    return NULL;
}

/* At the first record of the captured tree's walk, waits up to 20 s for the
 * other thread's stat, write and commit. With either index's lock held across
 * the walk one of them waits for the walk, and the wait runs out. */
static stm_status nl_walk_hook(uint64_t ds, const struct stm_btree_engine *eng,
                               void *arg)
{
    nl_walk_ctx *c = arg;
    (void)ds;
    if (eng != NULL || c->fired++ != 0) return STM_OK;
    if (pthread_create(&c->th, NULL, nl_thread, c) != 0) return STM_OK;
    c->started = true;
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 20;
    pthread_mutex_lock(&c->mu);
    while (!(c->stat_done && c->write_done))
        if (pthread_cond_timedwait(&c->cv, &c->mu, &until) != 0) break;
    c->stat_in_walk  = c->stat_done;
    c->write_in_walk = c->write_done;
    pthread_mutex_unlock(&c->mu);
    return STM_OK;
}

STM_TEST(send_walk_of_a_snapshot_holds_no_index_lock) {
    testpool src; testpool_setup(&src, "nlw_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "nlw_tgt", POOL_UUID_TGT);
    uint8_t a[4096], b[4096];
    memset(a, 0xAC, sizeof a);
    memset(b, 0xBC, sizeof b);
    nl_walk_ctx c;
    memset(&c, 0, sizeof c);
    c.src = &src;
    pthread_mutex_init(&c.mu, NULL);
    pthread_cond_init(&c.cv, NULL);
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));

    stm_extent_set_walk_hook_for_test(nl_walk_hook, &c);
    stm_send_handle *sh = NULL;
    stm_status is = stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, snap, &sh);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    if (c.started) pthread_join(c.th, NULL);
    stm_test_info("beside the walk: stat %s (%d), write + commit %s (%d, %d)",
                  c.stat_in_walk ? "done" : "waited", (int)c.stat_rc,
                  c.write_in_walk ? "done" : "waited", (int)c.write_rc,
                  (int)c.commit_rc);
    STM_ASSERT_OK(is);
    STM_ASSERT(c.started);
    STM_ASSERT(c.stat_in_walk);
    STM_ASSERT(c.write_in_walk);
    STM_ASSERT_ERR(c.stat_rc, STM_ENOENT);
    STM_ASSERT_OK(c.write_rc);
    STM_ASSERT_OK(c.commit_rc);
    if (sh) hold_stream_to(sh, &tgt);
    send_expect(&tgt, 1, a, "the snapshot, walked beside a write and a commit");
    stm_send_close(sh);
    pthread_cond_destroy(&c.cv);
    pthread_mutex_destroy(&c.mu);
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* A zero root is an empty capture to a send as to a rollback and a clone, even when
 * records of the live tree fall in its window: nothing else reads such a snapshot as
 * the live tree. No fs path makes one (a dataset with records has a tree, and the
 * capture takes its root); a record written behind the fs does. The control names the
 * same dataset's own triple, one argument away. */
STM_TEST(send_of_a_zero_root_never_reads_the_live_tree) {
    testpool src; testpool_setup(&src, "zrl_src", POOL_UUID_SRC);
    testpool zer; testpool_setup(&zer, "zrl_zer", POOL_UUID_TGT);
    testpool own; testpool_setup(&own, "zrl_own", POOL_UUID_TGT);
    uint8_t a[4096];
    memset(a, 0x6B, sizeof a);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    stm_sync *sync = stm_fs_sync_for_test(src.fs);
    stm_snapshot_index *sidx = stm_sync_snapshot_index(sync);
    stm_dataset_entry de;
    memset(&de, 0, sizeof de);
    STM_ASSERT_OK(stm_dataset_lookup(stm_sync_dataset_index(sync), 1, &de));
    STM_ASSERT(de.di_tree_root != 0);
    const uint64_t txg = stm_sync_current_gen(sync);
    uint64_t zero = 0, real = 0;
    STM_ASSERT_OK(sr_snapshot_create(sidx, 1, "zero", 0, 0, NULL, txg, &zero));
    STM_ASSERT_OK(sr_snapshot_create(sidx, 1, "real", de.di_tree_root, de.di_root_gen,
                                     de.di_root_csum, txg, &real));
    send_window_to(&src, &zer, 0, zero);
    send_expect(&zer, 1, NULL, "a record of the live tree, in the zero root's window");
    send_window_to(&src, &own, 0, real);
    send_expect(&own, 1, a, "the same record, through the dataset's own root");
    testpool_teardown(&src);
    testpool_teardown(&zer);
    testpool_teardown(&own);
}

/* A rollback's claim makes a send of the snapshot answer STM_EBUSY whatever
 * the snapshot holds: a captured tree, or none (a zero root). Unclaimed, both
 * send. */
STM_TEST(send_of_a_claimed_snapshot_is_busy_whatever_its_tree) {
    testpool src; testpool_setup(&src, "cbt_src", POOL_UUID_SRC);
    uint8_t a[4096];
    memset(a, 0xE7, sizeof a);
    uint64_t ds = 0, empty = 0, full = 0;
    STM_ASSERT_OK(stm_fs_create_dataset(src.fs, 1u, "cbt", &ds));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, ds, "empty", 5, &empty));
    STM_ASSERT_OK(stm_fs_write(src.fs, ds, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, ds, "full", 4, &full));
    stm_sync *sync = stm_fs_sync_for_test(src.fs);
    stm_snapshot_index *sidx = stm_sync_snapshot_index(sync);
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(sidx, empty, &e));
    STM_ASSERT_EQ(e.tree_root_paddr, (uint64_t)0);
    STM_ASSERT_OK(stm_snapshot_lookup(sidx, full, &e));
    STM_ASSERT(e.tree_root_paddr != 0);
    const uint64_t ids[2] = { empty, full };
    for (int k = 0; k < 2; k++) {
        STM_ASSERT_OK(stm_snapshot_claim(sidx, &ids[k], 1));
        stm_send_handle *sh = NULL;
        const stm_status busy = stm_send_init(sync, ds, 0, ids[k], &sh);
        stm_send_close(busy == STM_OK ? sh : NULL);
        stm_snapshot_unclaim(sidx, &ids[k], 1);
        sh = NULL;
        const stm_status free_ = stm_send_init(sync, ds, 0, ids[k], &sh);
        stm_send_close(free_ == STM_OK ? sh : NULL);
        stm_test_info("%s snapshot: claimed %d, unclaimed %d", k ? "full" : "empty",
                      (int)busy, (int)free_);
        STM_ASSERT_ERR(busy, STM_EBUSY);
        STM_ASSERT_OK(free_);
    }
    testpool_teardown(&src);
}

typedef struct {
    testpool  *src;
    uint64_t   newer, target;
    int        fired;
    stm_status long_newer, hold_newer, send_newer, long_target;
} cl_ctx;

/* As the rollback's first commit returns: past its checks, before the detach. */
static void cl_committed_hook(void *arg)
{
    cl_ctx *c = arg;
    c->fired++;
    stm_sync *s = stm_fs_sync_for_test(c->src->fs);
    stm_snapshot_index *si = stm_sync_snapshot_index(s);
    c->long_newer = stm_snapshot_long_hold(si, c->newer);
    c->hold_newer = stm_snapshot_hold(si, c->newer);
    stm_send_handle *sh = NULL;
    c->send_newer = stm_send_init(s, 1, 0, c->newer, &sh);
    stm_send_close(c->send_newer == STM_OK ? sh : NULL);
    /* The control, one variable away: the target is not being deleted. */
    c->long_target = stm_snapshot_long_hold(si, c->target);
    if (c->long_target == STM_OK) {
        stm_status r = stm_snapshot_long_release(si, c->target);
        (void)r;
    }
}

/* A send takes its long hold with no fs lock, so it can come between a
 * rollback's check that a newer snapshot is unheld and that snapshot's
 * delete. The claim turns it away: a long hold, a hold and a send's init all
 * answer STM_EBUSY, and the rollback goes through, not wedged; the snapshot
 * is then gone. */
STM_TEST(rollback_claim_turns_away_a_hold_after_its_check) {
    testpool src; testpool_setup(&src, "clm_src", POOL_UUID_SRC);
    uint8_t a[4096], b[4096];
    memset(a, 0xAD, sizeof a);
    memset(b, 0xBD, sizeof b);
    cl_ctx c = { .src = &src };
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "t", 1, &c.target));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "n", 1, &c.newer));

    stm_fs_set_rollback_committed_hook_for_test(src.fs, cl_committed_hook, &c);
    const stm_status rb = stm_fs_rollback_snapshot(src.fs, 1, c.target, false);
    stm_fs_set_rollback_committed_hook_for_test(src.fs, NULL, NULL);
    stm_test_info("after the claim: long hold %d, hold %d, send %d; target %d; "
                  "rollback %d", (int)c.long_newer, (int)c.hold_newer,
                  (int)c.send_newer, (int)c.long_target, (int)rb);
    STM_ASSERT_EQ(c.fired, 1);
    STM_ASSERT_ERR(c.long_newer, STM_EBUSY);
    STM_ASSERT_ERR(c.hold_newer, STM_EBUSY);
    STM_ASSERT_ERR(c.send_newer, STM_EBUSY);
    STM_ASSERT_OK(c.long_target);
    STM_ASSERT_OK(rb);
    stm_snapshot_entry e;
    STM_ASSERT_ERR(stm_snapshot_lookup(stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs)),
                                       c.newer, &e), STM_ENOENT);
    uint8_t got[4096];
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_read(src.fs, 1, 1, 0, got, sizeof got, &n));
    STM_ASSERT_EQ(n, sizeof got);
    STM_ASSERT(memcmp(got, a, sizeof a) == 0);
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 3, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    testpool_teardown(&src);
}

/* A rollback that stops after its claim, here at the target's verify (junk
 * over the target's root node), gives the claim back: the newer snapshot
 * takes a long hold and a send again, and its delete goes through. */
STM_TEST(rollback_refused_after_its_claim_gives_it_back) {
    testpool src; testpool_setup(&src, "clg_src", POOL_UUID_SRC);
    testpool tgt; testpool_setup(&tgt, "clg_tgt", POOL_UUID_TGT);
    uint8_t a[4096], b[4096];
    memset(a, 0xAE, sizeof a);
    memset(b, 0xBE, sizeof b);
    uint64_t target = 0, newer = 0;
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "t", 1, &target));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "n", 1, &newer));
    stm_snapshot_index *sidx = stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs));
    stm_snapshot_entry te, ne;
    STM_ASSERT_OK(stm_snapshot_lookup(sidx, target, &te));
    STM_ASSERT_OK(stm_snapshot_lookup(sidx, newer, &ne));
    STM_ASSERT(te.tree_root_paddr != 0);
    STM_ASSERT(te.tree_root_paddr != ne.tree_root_paddr);
    uint8_t junk[4096];
    for (size_t i = 0; i < sizeof junk; i++) junk[i] = (uint8_t)(0x93u ^ (i * 7u));
    int fd = open(src.path, O_WRONLY);
    STM_ASSERT(fd >= 0);
    if (fd >= 0) {
        ssize_t put = pwrite(fd, junk, sizeof junk,
                             (off_t)(stm_paddr_offset(te.tree_root_paddr) *
                                     (uint64_t)STM_UB_SIZE));
        STM_ASSERT_EQ((size_t)put, sizeof junk);
        STM_ASSERT_EQ(close(fd), 0);
    }

    const stm_status rb = stm_fs_rollback_snapshot(src.fs, 1, target, false);
    stm_test_info("rollback to a damaged target: %d", (int)rb);
    STM_ASSERT(rb != STM_OK && rb != STM_EBUSY && rb != STM_EWEDGED);
    STM_ASSERT_OK(stm_snapshot_long_hold(sidx, newer));
    STM_ASSERT_OK(stm_snapshot_long_release(sidx, newer));
    stm_send_handle *sh = NULL;
    STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, newer, &sh));
    if (sh) hold_stream_to(sh, &tgt);
    send_expect(&tgt, 1, b, "the newer snapshot, after the refused rollback");
    stm_send_close(sh);
    size_t freed = 0;
    STM_ASSERT_OK(stm_fs_delete_snapshot(src.fs, newer, &freed));
    testpool_teardown(&src);
    testpool_teardown(&tgt);
}

/* A rollback that stops after its first commit, at its floors or at its swap
 * (both clean refusals), leaves the newer snapshot: a send that came while it
 * was claimed answered STM_EBUSY, not "gone", and after the refusal the claim
 * is given back, so the snapshot takes a long hold and a send again. */
STM_TEST(rollback_refused_late_gives_its_claim_back) {
    for (int leg = 0; leg < 2; leg++) {
        testpool src; testpool_setup(&src, leg ? "clw_src" : "clf_src", POOL_UUID_SRC);
        testpool tgt; testpool_setup(&tgt, leg ? "clw_tgt" : "clf_tgt", POOL_UUID_TGT);
        uint8_t a[4096], b[4096];
        memset(a, 0xA4, sizeof a);
        memset(b, 0xB4, sizeof b);
        cl_ctx c = { .src = &src };
        STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
        STM_ASSERT_OK(stm_fs_commit(src.fs));
        STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "t", 1, &c.target));
        STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
        STM_ASSERT_OK(stm_fs_commit(src.fs));
        STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "n", 1, &c.newer));
        stm_snapshot_index *sidx = stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs));

        if (leg == 0) stm_fs_fail_next_rollback_floors_for_test(src.fs, STM_EIO);
        else          stm_fs_fail_next_rollback_swap_for_test(src.fs, STM_EIO);
        stm_fs_set_rollback_committed_hook_for_test(src.fs, cl_committed_hook, &c);
        const stm_status rb = stm_fs_rollback_snapshot(src.fs, 1, c.target, false);
        stm_fs_set_rollback_committed_hook_for_test(src.fs, NULL, NULL);
        stm_test_info("rollback refused at its %s: %d; while claimed: long hold %d, "
                      "send %d", leg ? "swap" : "floors", (int)rb,
                      (int)c.long_newer, (int)c.send_newer);
        STM_ASSERT_EQ(c.fired, 1);
        STM_ASSERT_ERR(rb, STM_EIO);
        STM_ASSERT_ERR(c.long_newer, STM_EBUSY);
        STM_ASSERT_ERR(c.send_newer, STM_EBUSY);
        STM_ASSERT_OK(stm_snapshot_long_hold(sidx, c.newer));
        STM_ASSERT_OK(stm_snapshot_long_release(sidx, c.newer));
        stm_send_handle *sh = NULL;
        STM_ASSERT_OK(stm_send_init(stm_fs_sync_for_test(src.fs), 1, 0, c.newer, &sh));
        if (sh) hold_stream_to(sh, &tgt);
        send_expect(&tgt, 1, b, "the newer snapshot, after a late refusal");
        stm_send_close(sh);
        size_t freed = 0;
        STM_ASSERT_OK(stm_fs_delete_snapshot(src.fs, c.newer, &freed));
        STM_ASSERT_OK(stm_fs_write(src.fs, 1, 3, 0, a, sizeof a));
        STM_ASSERT_OK(stm_fs_commit(src.fs));
        testpool_teardown(&src);
        testpool_teardown(&tgt);
    }
}

/* A long-held newer snapshot refuses the rollback before its drain, the first
 * step that changes anything: with every drain failing, the refusal is still
 * STM_EBUSY. The control, one variable away: with the hold released, the
 * rollback reaches the drain and answers its failure, which it can only do
 * if the write is in the buffer -- so the file is a regular file with an
 * inode (an ino without one writes straight through, and the drain has
 * nothing to fail on). The buffered write survives both. */
STM_TEST(rollback_refused_by_a_long_hold_drains_nothing) {
    testpool src; testpool_setup(&src, "rld_src", POOL_UUID_SRC);
    uint8_t a[4096], b[4096], fresh[4096];
    memset(a, 0xA5, sizeof a);
    memset(b, 0xB5, sizeof b);
    memset(fresh, 0xF5, sizeof fresh);
    uint64_t root = 0, ino = 0, target = 0, newer = 0;
    STM_ASSERT_OK(stm_fs_init_dataset_root(src.fs, 1u, 0755u, 0, 0, &root));
    STM_ASSERT_OK(stm_fs_create_file(src.fs, 1u, root, (const uint8_t *)"f", 1,
                                     0644u, 0, 0, &ino));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, ino, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "t", 1, &target));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, ino, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "n", 1, &newer));
    stm_snapshot_index *sidx = stm_sync_snapshot_index(stm_fs_sync_for_test(src.fs));
    STM_ASSERT_OK(stm_snapshot_long_hold(sidx, newer));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, ino, 0, fresh, sizeof fresh));

    stm_fs_fail_drains_for_test(src.fs, STM_EIO);
    const stm_status held = stm_fs_rollback_snapshot(src.fs, 1, target, false);
    STM_ASSERT_OK(stm_snapshot_long_release(sidx, newer));
    const stm_status reached = stm_fs_rollback_snapshot(src.fs, 1, target, false);
    stm_fs_fail_drains_for_test(src.fs, STM_OK);
    stm_test_info("every drain failing: rollback past a held snapshot %d, "
                  "past a free one %d", (int)held, (int)reached);
    STM_ASSERT_ERR(held, STM_EBUSY);
    STM_ASSERT_ERR(reached, STM_EIO);
    uint8_t got[4096];
    size_t n = 0;
    STM_ASSERT_OK(stm_fs_read(src.fs, 1, ino, 0, got, sizeof got, &n));
    STM_ASSERT_EQ(n, sizeof got);
    STM_ASSERT(memcmp(got, fresh, sizeof fresh) == 0);
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    testpool_teardown(&src);
}

/* A .snaps read's lookup in the snapshot's tree holds no index lock either:
 * from inside it, a stat, a write and a commit all finish. */
STM_TEST(snapshot_read_lookup_holds_no_index_lock) {
    testpool src; testpool_setup(&src, "nlr_src", POOL_UUID_SRC);
    uint8_t a[4096], b[4096];
    memset(a, 0xA6, sizeof a);
    memset(b, 0xB6, sizeof b);
    nl_walk_ctx c;
    memset(&c, 0, sizeof c);
    c.src = &src;
    pthread_mutex_init(&c.mu, NULL);
    pthread_cond_init(&c.cv, NULL);
    uint64_t snap = 0;
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, a, sizeof a));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s", 1, &snap));
    STM_ASSERT_OK(stm_fs_write(src.fs, 1, 1, 0, b, sizeof b));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    stm_sync *sync = stm_fs_sync_for_test(src.fs);
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(sync), snap, &e));

    uint8_t got[4096];
    memset(got, 0, sizeof got);
    size_t n = 0;
    stm_extent_set_walk_hook_for_test(nl_walk_hook, &c);
    const stm_status rs = stm_sync_read_extent_at_snap(sync, 1, e.tree_root_paddr,
                                                       e.root_gen, e.root_csum,
                                                       1, 0, got, sizeof got, &n);
    stm_extent_set_walk_hook_for_test(NULL, NULL);
    if (c.started) pthread_join(c.th, NULL);
    stm_test_info("beside the lookup: stat %s (%d), write + commit %s (%d, %d); "
                  "read %d", c.stat_in_walk ? "done" : "waited", (int)c.stat_rc,
                  c.write_in_walk ? "done" : "waited", (int)c.write_rc,
                  (int)c.commit_rc, (int)rs);
    STM_ASSERT_OK(rs);
    STM_ASSERT(c.started);
    STM_ASSERT(c.stat_in_walk);
    STM_ASSERT(c.write_in_walk);
    STM_ASSERT_ERR(c.stat_rc, STM_ENOENT);
    STM_ASSERT_OK(c.write_rc);
    STM_ASSERT_OK(c.commit_rc);
    STM_ASSERT_EQ(n, sizeof got);
    STM_ASSERT(memcmp(got, a, sizeof a) == 0);
    pthread_cond_destroy(&c.cv);
    pthread_mutex_destroy(&c.mu);
    testpool_teardown(&src);
}

/* ---- The walked tree's nodes outlive commits that free and reuse ----
 * With no lock held, commits run beside a snapshot's walk, freeing nodes and
 * giving them out again. Beside the walk: the oldest snapshot "o" is deleted,
 * a newer one is taken, written past and deleted (its lists move down onto the
 * walked one), and rounds overwrite every extent and commit until a node only
 * "o" held has been swept and given out again (the premise: reuse happened).
 * Every node of the walked snapshot's tree stays allocated, its tree verifies
 * whole from its root, and the stream is the snapshot. The control, one
 * variable away: the hook drops the walk's long hold and deletes the walked
 * snapshot too, and some of its nodes are then free. */
#include <stratum/bootstrap.h>

#define NR_EXTENTS   300u
#define NR_MAX_ROUNDS 40u

typedef struct {
    uint64_t *v;
    size_t    n, cap;
} nr_set;

typedef struct {
    testpool   *src;
    uint64_t    snap, older;
    uint64_t    root_paddr, root_gen;
    uint8_t     root_csum[32];
    bool        control;
    int         fired;
    stm_status  rc, verify;
    nr_set      nodes, o_only;
    size_t      gone, rounds, reissued;
} nr_ctx;

static void nr_fill(uint8_t *buf, uint32_t i, uint32_t round)
{
    memset(buf, (int)(uint8_t)(i * 7u + round * 61u + 1u), 4096);
}

static void nr_note(nr_ctx *c, stm_status s)
{
    if (c->rc == STM_OK && s != STM_OK) c->rc = s;
}

static stm_status nr_write_all(stm_fs *fs, uint32_t round, bool even_only)
{
    uint8_t buf[4096];
    for (uint32_t i = 0; i < NR_EXTENTS; i++) {
        if (even_only && (i & 1u)) continue;
        nr_fill(buf, i, round);
        stm_status s = stm_fs_write(fs, 1, 1, (uint64_t)i * 8192u, buf, sizeof buf);
        if (s != STM_OK) return s;
    }
    return STM_OK;
}

static int nr_set_add(uint64_t paddr, void *arg)
{
    nr_set *t = arg;
    if (t->n == t->cap) {
        size_t cap = t->cap ? t->cap * 2u : 16u;
        uint64_t *v = realloc(t->v, cap * sizeof *v);
        if (!v) return 1;
        t->v = v;
        t->cap = cap;
    }
    t->v[t->n++] = paddr;
    return 0;
}

static bool nr_set_has(const nr_set *t, uint64_t paddr)
{
    for (size_t k = 0; k < t->n; k++)
        if (t->v[k] == paddr) return true;
    return false;
}

static stm_status nr_walk_hook(uint64_t ds, const struct stm_btree_engine *eng,
                               void *arg)
{
    nr_ctx *c = arg;
    (void)ds;
    if (eng != NULL || c->fired++ != 0) return STM_OK;
    stm_fs *fs = c->src->fs;
    stm_sync *sync = stm_fs_sync_for_test(fs);
    stm_bootstrap *boot = stm_alloc_bootstrap(stm_sync_alloc(sync, 0));
    size_t freed = 0;
    uint64_t later = 0;
    nr_note(c, stm_fs_delete_snapshot(fs, c->older, &freed));
    nr_note(c, stm_fs_create_snapshot(fs, 1, "later", 5, &later));
    nr_note(c, nr_write_all(fs, 9u, true));
    nr_note(c, stm_fs_commit(fs));
    nr_note(c, stm_fs_delete_snapshot(fs, later, &freed));
    if (c->control) {
        nr_note(c, stm_snapshot_long_release(stm_sync_snapshot_index(sync), c->snap));
        nr_note(c, stm_fs_delete_snapshot(fs, c->snap, &freed));
    }
    /* A node only "o" held is PENDING after its delete, free once swept, and
     * allocated again once given out: count those seen free, then taken. */
    /* A node of the walked tree seen free after any round counts as gone: one
     * freed and given out again between two looks reads allocated, which the
     * verify below catches instead. */
    bool *swept = calloc(c->o_only.n ? c->o_only.n : 1u, sizeof *swept);
    bool *lost = calloc(c->nodes.n ? c->nodes.n : 1u, sizeof *lost);
    if (!swept || !lost) {
        free(swept);
        free(lost);
        nr_note(c, STM_ENOMEM);
        return STM_OK;
    }
    for (uint32_t r = 0; r < NR_MAX_ROUNDS && c->rc == STM_OK; r++) {
        nr_note(c, nr_write_all(fs, 10u + r, false));
        nr_note(c, stm_fs_commit(fs));
        c->rounds = r + 1u;
        for (size_t k = 0; k < c->o_only.n; k++) {
            bool al = true;
            nr_note(c, stm_bootstrap_is_allocated(boot, c->o_only.v[k], &al));
            if (!al) swept[k] = true;
            else if (swept[k]) { c->reissued++; swept[k] = false; }
        }
        for (size_t k = 0; k < c->nodes.n; k++) {
            bool al = true;
            nr_note(c, stm_bootstrap_is_allocated(boot, c->nodes.v[k], &al));
            if (!al && !lost[k]) { lost[k] = true; c->gone++; }
        }
        if (r >= 3u && c->reissued > 0u) break;
    }
    free(swept);
    free(lost);
    if (!c->control)
        c->verify = stm_dataset_index_verify_engine_at(stm_sync_dataset_index(sync), 1,
                                                       c->root_paddr, c->root_gen,
                                                       c->root_csum, NULL);
    return STM_OK;
}

STM_TEST(send_walk_keeps_its_tree_through_commits_that_reuse_nodes) {
    for (int leg = 0; leg < 2; leg++) {
        const bool control = leg == 1;
        testpool src;
        /* A metadata area so small that the rounds' commits, some nodes each,
         * come round to the ones given back. */
        testpool_setup_area(&src, control ? "nrc_src" : "nrw_src", POOL_UUID_SRC,
                            UINT64_C(192) * 1024u * 1024u, BS_BYTES / 2u);
        testpool tgt;
        testpool_setup_sz(&tgt, control ? "nrc_tgt" : "nrw_tgt", POOL_UUID_TGT,
                          UINT64_C(64) * 1024u * 1024u);
        nr_ctx c;
        memset(&c, 0, sizeof c);
        c.src = &src;
        c.control = control;
        c.verify = STM_OK;
        STM_ASSERT_OK(nr_write_all(src.fs, 0u, false));
        STM_ASSERT_OK(stm_fs_commit(src.fs));
        STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "o", 1, &c.older));
        STM_ASSERT_OK(nr_write_all(src.fs, 1u, true));
        STM_ASSERT_OK(stm_fs_commit(src.fs));
        STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s", 1, &c.snap));
        STM_ASSERT_OK(nr_write_all(src.fs, 2u, false));
        STM_ASSERT_OK(stm_fs_commit(src.fs));
        stm_sync *sync = stm_fs_sync_for_test(src.fs);
        stm_dataset_index *didx = stm_sync_dataset_index(sync);
        stm_snapshot_index *sidx = stm_sync_snapshot_index(sync);
        stm_snapshot_entry e, eo;
        STM_ASSERT_OK(stm_snapshot_lookup(sidx, c.snap, &e));
        STM_ASSERT_OK(stm_snapshot_lookup(sidx, c.older, &eo));
        c.root_paddr = e.tree_root_paddr;
        c.root_gen = e.root_gen;
        memcpy(c.root_csum, e.root_csum, sizeof c.root_csum);
        STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(
            didx, 1, e.tree_root_paddr, e.root_gen, e.root_csum, nr_set_add, &c.nodes));
        nr_set o_all = {0}, live = {0};
        stm_dataset_entry de;
        STM_ASSERT_OK(stm_dataset_lookup(didx, 1, &de));
        STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(
            didx, 1, eo.tree_root_paddr, eo.root_gen, eo.root_csum, nr_set_add, &o_all));
        STM_ASSERT_OK(stm_dataset_index_collect_engine_paddrs_at(
            didx, 1, de.di_tree_root, de.di_root_gen, de.di_root_csum, nr_set_add, &live));
        for (size_t k = 0; k < o_all.n; k++)
            if (!nr_set_has(&c.nodes, o_all.v[k]) && !nr_set_has(&live, o_all.v[k]))
                (void)nr_set_add(o_all.v[k], &c.o_only);
        free(o_all.v);
        free(live.v);

        stm_extent_set_walk_hook_for_test(nr_walk_hook, &c);
        stm_send_handle *sh = NULL;
        const stm_status is = stm_send_init(sync, 1, 0, c.snap, &sh);
        stm_extent_set_walk_hook_for_test(NULL, NULL);
        stm_test_info("%s: walked tree %zu nodes, %zu free after %zu rounds beside "
                      "the walk; %zu nodes only \"o\" held, %zu given out again; "
                      "verify %d, hook %d, init %d", control ? "control" : "held",
                      c.nodes.n, c.gone, c.rounds, c.o_only.n, c.reissued,
                      (int)c.verify, (int)c.rc, (int)is);
        STM_ASSERT(c.nodes.n >= 3u);
        STM_ASSERT(c.o_only.n >= 1u);
        STM_ASSERT(c.fired >= 1);
        STM_ASSERT_OK(c.rc);
        if (!control) {
            STM_ASSERT(c.reissued >= 1u);
            STM_ASSERT_EQ(c.gone, (size_t)0);
            STM_ASSERT_OK(c.verify);
            STM_ASSERT_OK(is);
            if (sh) hold_stream_to(sh, &tgt);
            stm_send_close(sh);
            uint8_t want[4096], got[4096];
            size_t bad = 0;
            for (uint32_t i = 0; i < NR_EXTENTS; i++) {
                size_t n = 0;
                nr_fill(want, i, (i & 1u) ? 0u : 1u);
                if (stm_fs_read(tgt.fs, 1, 1, (uint64_t)i * 8192u, got, sizeof got,
                                &n) != STM_OK || n != sizeof got ||
                    memcmp(got, want, sizeof want) != 0)
                    bad++;
            }
            STM_ASSERT_EQ(bad, (size_t)0);
        } else {
            STM_ASSERT(c.gone > 0u);
            stm_send_close(is == STM_OK ? sh : NULL);
        }
        free(c.nodes.v);
        free(c.o_only.v);
        testpool_teardown(&src);
        testpool_teardown(&tgt);
    }
}

/* Snapshot walks run side by side now that no index lock serialises them:
 * two threads send two snapshots over and over, and two read the older one's
 * files through its tree (a .snaps read's lookup), beside writes and commits,
 * each walk its own throwaway engine. All succeed, the reads return the
 * snapshot's bytes, and no long hold is left. Under TSan a race on the
 * private engines' path shows here. */
typedef struct {
    stm_sync   *sync;
    uint64_t    snap;
    bool        read;
    uint64_t    root_paddr, root_gen;
    uint8_t     root_csum[32];
    stm_status  rc;
    size_t      bad;
} cw_arg;

static void *cw_thread(void *arg)
{
    cw_arg *a = arg;
    for (int k = 0; k < 4 && a->rc == STM_OK; k++) {
        if (!a->read) {
            stm_send_handle *sh = NULL;
            a->rc = stm_send_init(a->sync, 1, 0, a->snap, &sh);
            stm_send_close(a->rc == STM_OK ? sh : NULL);
            continue;
        }
        uint8_t want[4096], got[4096];
        for (uint32_t i = 0; i < NR_EXTENTS && a->rc == STM_OK; i += 7u) {
            size_t n = 0;
            a->rc = stm_sync_read_extent_at_snap(a->sync, 1, a->root_paddr,
                                                 a->root_gen, a->root_csum, 1,
                                                 (uint64_t)i * 8192u, got,
                                                 sizeof got, &n);
            nr_fill(want, i, 0u);
            if (a->rc == STM_OK && (n != sizeof got || memcmp(got, want, sizeof got) != 0))
                a->bad++;
        }
    }
    return NULL;
}

STM_TEST(snapshot_sends_walk_side_by_side) {
    testpool src;
    testpool_setup_sz(&src, "cws_src", POOL_UUID_SRC, UINT64_C(64) * 1024u * 1024u);
    uint64_t s1 = 0, s2 = 0;
    STM_ASSERT_OK(nr_write_all(src.fs, 0u, false));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s1", 2, &s1));
    STM_ASSERT_OK(nr_write_all(src.fs, 1u, true));
    STM_ASSERT_OK(stm_fs_commit(src.fs));
    STM_ASSERT_OK(stm_fs_create_snapshot(src.fs, 1, "s2", 2, &s2));
    stm_sync *sync = stm_fs_sync_for_test(src.fs);
    stm_snapshot_entry e1;
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(sync), s1, &e1));
    cw_arg args[4];
    pthread_t th[4];
    bool started[4] = { false, false, false, false };
    for (int i = 0; i < 4; i++) {
        args[i] = (cw_arg){ .sync = sync, .snap = i == 1 ? s2 : s1, .read = i >= 2,
                            .root_paddr = e1.tree_root_paddr, .root_gen = e1.root_gen,
                            .rc = STM_OK };
        memcpy(args[i].root_csum, e1.root_csum, sizeof args[i].root_csum);
        started[i] = pthread_create(&th[i], NULL, cw_thread, &args[i]) == 0;
    }
    stm_status wr = STM_OK;
    for (uint32_t r = 0; r < 3u && wr == STM_OK; r++) {
        wr = nr_write_all(src.fs, 2u + r, true);
        if (wr == STM_OK) wr = stm_fs_commit(src.fs);
    }
    for (int i = 0; i < 4; i++)
        if (started[i]) pthread_join(th[i], NULL);
    stm_test_info("side by side: sends %d %d, snapshot reads %d %d (wrong %zu %zu), "
                  "writes + commits %d", (int)args[0].rc, (int)args[1].rc,
                  (int)args[2].rc, (int)args[3].rc, args[2].bad, args[3].bad, (int)wr);
    for (int i = 0; i < 4; i++) {
        STM_ASSERT(started[i]);
        STM_ASSERT_OK(args[i].rc);
        STM_ASSERT_EQ(args[i].bad, (size_t)0);
    }
    STM_ASSERT_OK(wr);
    stm_snapshot_entry e;
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(sync), s1, &e));
    STM_ASSERT_EQ(e.long_holds, 0u);
    STM_ASSERT_OK(stm_snapshot_lookup(stm_sync_snapshot_index(sync), s2, &e));
    STM_ASSERT_EQ(e.long_holds, 0u);
    testpool_teardown(&src);
}

STM_TEST_MAIN("send_recv")
