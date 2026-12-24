/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Uberblock encode/decode with BLAKE3-256 csum.
 *
 * ARCHITECTURE §5.4. The on-disk layout is defined by the packed
 * stm_uberblock struct in <stratum/super.h>; encode/decode here is a
 * bytewise pass that honors the little-endian convention. The csum is
 * BLAKE3-256 of the bytes before it, [0, STM_UB_SIZE - 32), which every
 * version keeps (ARCHITECTURE section 5.4.1).
 */

#include <stratum/super.h>
#include <stratum/hash.h>

#include <string.h>

void stm_ub_csum(const void *buf, size_t buf_len, uint8_t out[32])
{
    if (buf_len < STM_UB_SIZE) {
        memset(out, 0, 32);
        return;
    }
    /* The first (size - 32) bytes; the trailing 32 are the csum itself
     * and are not hashed. */
    stm_blake3_hash h;
    stm_blake3(buf, STM_UB_SIZE - 32, &h);
    memcpy(out, h.bytes, 32);
}

stm_status stm_ub_encode(const stm_uberblock *ub, void *buf, size_t buf_len)
{
    if (!ub || !buf) return STM_EINVAL;
    if (buf_len < STM_UB_SIZE) return STM_ERANGE;

    /* The struct is already in on-disk layout (le* accessors, fixed
     * sizes, _Static_assert'd at 4096). Copy verbatim. */
    memcpy(buf, ub, STM_UB_SIZE);

    /* Hash and write csum. */
    uint8_t csum[32];
    stm_ub_csum(buf, STM_UB_SIZE, csum);
    memcpy((uint8_t *)buf + offsetof(stm_uberblock, ub_csum), csum, 32);

    return STM_OK;
}

stm_status stm_ub_decode(const void *buf, size_t buf_len, stm_uberblock *out_ub)
{
    if (!buf || !out_ub) return STM_EINVAL;
    if (buf_len != STM_UB_SIZE) return STM_ERANGE;

    const stm_uberblock *on_disk = (const stm_uberblock *)buf;

    /* Magic + version checks first — they fail fast on obviously
     * wrong buffers (uninitialized disk, wrong offset, etc.).
     *
     * R13 P2-1: magic mismatch and version mismatch return DIFFERENT
     * status codes so mount_scan can tell "blank slot" from "slot
     * holds a pool at an incompatible version". STM_ENOENT = "nothing
     * here"; STM_EBADVERSION = "something here, wrong version". */
    uint64_t magic = stm_load_le64(on_disk->ub_magic);
    if (magic != STM_UB_MAGIC) return STM_ENOENT;
    uint32_t version = stm_load_le32(on_disk->ub_version);
    /* 9.8-BE (chunk 7b): ranged gate — the first upgrade-on-mount
     * window. [MIN_COMPAT, STM_UB_VERSION] mounts; the pool is
     * stamped STM_UB_VERSION at its next commit (sync.c). Anything
     * older or newer refuses as before. */
    if (version < STM_UB_VERSION_MIN_COMPAT || version > STM_UB_VERSION)
        return STM_EBADVERSION;

    /* R14 P3-3: ub_gen == 0 is not a valid committed UB. The first
     * durable UB a pool ever writes is at gen=1 (fresh first commit
     * or mount-claim). A slot carrying magic+version but gen=0 is
     * either corrupt or an attacker-forged UB trying to pose as
     * committed state. Reject explicitly so `compute_auth_gen`
     * doesn't need to special-case a 0 sentinel. */
    uint64_t gen_field = stm_load_le64(on_disk->ub_gen);
    if (gen_field == 0) return STM_ECORRUPT;

    /* ub_csum is the BLAKE3-256 of the bytes before it. */
    uint8_t expected[32];
    stm_ub_csum(buf, STM_UB_SIZE, expected);

    /* Constant-time compare is overkill (this is integrity, not auth
     * with secret key material), but it costs nothing here. */
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++) {
        diff |= (uint8_t)(expected[i] ^ on_disk->ub_csum[i]);
    }
    if (diff != 0) return STM_ECORRUPT;

    /* All checks passed; hand back the struct. */
    memcpy(out_ub, buf, STM_UB_SIZE);
    return STM_OK;
}

/* Where every version keeps them (super.h, stm_ub_is_newer). */
_Static_assert(offsetof(stm_uberblock, ub_magic) == 0u &&
               offsetof(stm_uberblock, ub_version) == 8u &&
               offsetof(stm_uberblock, ub_csum) == STM_UB_SIZE - 32u,
               "a newer build's uberblock is told by these three fields");

/* The version of the uberblock in `buf` when its kept fields verify (the
 * magic and the csum), 0 when they do not. */
static uint32_t ub_kept_version(const void *buf, size_t buf_len)
{
    if (!buf || buf_len != STM_UB_SIZE) return 0u;
    const stm_uberblock *on_disk = (const stm_uberblock *)buf;
    if (stm_load_le64(on_disk->ub_magic) != STM_UB_MAGIC) return 0u;
    uint8_t expected[32];
    stm_ub_csum(buf, STM_UB_SIZE, expected);
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++)
        diff |= (uint8_t)(expected[i] ^ on_disk->ub_csum[i]);
    return diff == 0 ? stm_load_le32(on_disk->ub_version) : 0u;
}

bool stm_ub_is_newer(const void *buf, size_t buf_len)
{
    return ub_kept_version(buf, buf_len) > STM_UB_VERSION;
}

bool stm_ub_is_older(const void *buf, size_t buf_len)
{
    uint32_t version = ub_kept_version(buf, buf_len);
    return version != 0u && version < STM_UB_VERSION_MIN_COMPAT;
}

stm_status stm_ub_device_bytes(const stm_uberblock *ub, uint64_t *out_bytes)
{
    if (!ub || !out_bytes) return STM_EINVAL;
    uint16_t count = stm_load_le16(ub->ub_device_count);
    uint16_t id = stm_load_le16(ub->ub_device_id);
    if (count > sizeof ub->ub_roster / STM_UB_ROSTER_SLOT_BYTES || id >= count)
        return STM_ECORRUPT;
    le64 sz;
    memcpy(sz.v, ub->ub_roster + (size_t)id * STM_UB_ROSTER_SLOT_BYTES +
                     STM_UB_ROSTER_SIZE_OFF, sizeof sz.v);
    uint64_t bytes = stm_load_le64(sz);
    uint64_t lo[STM_LABELS_PER_DEVICE];
    if (stm_label_offsets(bytes, lo) != STM_OK) return STM_ECORRUPT;
    *out_bytes = bytes;
    return STM_OK;
}

/* ========================================================================= */
/* Device identity record (v36).                                              */
/* ========================================================================= */

_Static_assert(offsetof(stm_dev_identity, id_csum) == STM_UB_SIZE - 32u,
               "the identity csum sits where an uberblock's does");

stm_status stm_id_encode(const stm_dev_identity *id, void *buf, size_t buf_len)
{
    if (!id || !buf) return STM_EINVAL;
    if (buf_len < STM_UB_SIZE) return STM_ERANGE;

    stm_dev_identity rec;
    memcpy(&rec, id, sizeof rec);
    rec.id_magic = stm_store_le64(STM_ID_MAGIC);
    rec.id_version = stm_store_le32(STM_ID_VERSION);
    stm_ub_csum(&rec, sizeof rec, rec.id_csum);
    memcpy(buf, &rec, sizeof rec);
    return STM_OK;
}

static bool id_uuid_zero(const le64 uuid[2])
{
    return stm_load_le64(uuid[0]) == 0 && stm_load_le64(uuid[1]) == 0;
}

stm_status stm_id_decode(const void *buf, size_t buf_len, stm_dev_identity *out)
{
    if (!buf || !out) return STM_EINVAL;
    if (buf_len != STM_UB_SIZE) return STM_ERANGE;

    stm_dev_identity rec;
    memcpy(&rec, buf, sizeof rec);
    if (stm_load_le64(rec.id_magic) != STM_ID_MAGIC) return STM_ENOENT;
    if (stm_load_le32(rec.id_version) != STM_ID_VERSION) return STM_EBADVERSION;

    uint8_t expected[32];
    stm_ub_csum(&rec, sizeof rec, expected);
    uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++)
        diff |= (uint8_t)(expected[i] ^ rec.id_csum[i]);
    if (diff != 0) return STM_ECORRUPT;

    /* A verified record that breaks its own rules was written by no build
     * of this version. */
    if (stm_load_le32(rec.id_flags) != 0) return STM_ECORRUPT;
    if (id_uuid_zero(rec.id_pool_uuid) || id_uuid_zero(rec.id_device_uuid))
        return STM_ECORRUPT;
    uint64_t lo[STM_LABELS_PER_DEVICE];
    if (stm_label_offsets(stm_load_le64(rec.id_device_bytes), lo) != STM_OK)
        return STM_ECORRUPT;
    for (size_t i = 0; i < sizeof rec.id_reserved; i++)
        if (rec.id_reserved[i] != 0) return STM_ECORRUPT;

    memcpy(out, &rec, sizeof rec);
    return STM_OK;
}

/* ========================================================================= */
/* Key-schema header packing (P4-4a, ARCH §7.7.3).                            */
/* ========================================================================= */

void stm_ub_key_schema_pack(const stm_ub_key_schema_hdr *hdr,
                              uint8_t out[512])
{
    memset(out, 0, 512);
    le32 magic   = stm_store_le32(hdr->ks_magic);
    le32 version = stm_store_le32(hdr->ks_version);
    le64 flags   = stm_store_le64(hdr->ks_flags);
    memcpy(out + 0, magic.v,   4);
    memcpy(out + 4, version.v, 4);
    memcpy(out + 8, flags.v,   8);
    /* stm_bptr is a packed struct — copy directly. */
    memcpy(out + 16, &hdr->ks_root, sizeof hdr->ks_root);
    memcpy(out + 80, hdr->ks_root_gen.v, 8);
    /* [88..512) stays zero from the memset above. */
}

stm_status stm_ub_key_schema_unpack(const uint8_t in[512],
                                      stm_ub_key_schema_hdr *out)
{
    le32 magic_le, version_le;
    le64 flags_le;
    memcpy(magic_le.v,   in + 0, 4);
    memcpy(version_le.v, in + 4, 4);
    memcpy(flags_le.v,   in + 8, 8);

    uint32_t magic   = stm_load_le32(magic_le);
    uint32_t version = stm_load_le32(version_le);
    if (magic   != STM_UB_KEY_SCHEMA_MAGIC)   return STM_EBADVERSION;
    if (version != STM_UB_KEY_SCHEMA_VERSION) return STM_EBADVERSION;

    out->ks_magic   = magic;
    out->ks_version = version;
    out->ks_flags   = stm_load_le64(flags_le);
    memcpy(&out->ks_root, in + 16, sizeof out->ks_root);
    memcpy(out->ks_root_gen.v, in + 80, 8);
    return STM_OK;
}

/* ========================================================================= */
/* Durable scrub state packing (P5-durable-cursors, v8).                      */
/* ========================================================================= */

/* On-disk layout (64 bytes) inside ub_scrub_state[]:
 *   off  size   field
 *   0    1      scrub_state (u8 enum)
 *   1    1      reserved (zero)
 *   2    2      cursor_device_id (le16)
 *   4    4      reserved (zero)
 *   8    8      cursor_start_block  (le64)
 *  16    8      blocks_verified     (le64)
 *  24    8      blocks_failed       (le64)
 *  32    8      blocks_repaired     (le64)
 *  40    8      blocks_unrepairable (le64)
 *  48    8      ranges_processed    (le64)
 *  56    8      snapshot_cursor     (le64)
 *  64    -      total
 */
void stm_ub_scrub_state_pack(const stm_ub_scrub_state *state,
                              uint8_t out[64])
{
    memset(out, 0, 64);
    out[0] = state->scrub_state;
    /* out[1] reserved */
    le16 cd  = stm_store_le16(state->cursor_device_id);
    memcpy(out + 2, cd.v, 2);
    /* out[4..8) reserved */
    le64 csb = stm_store_le64(state->cursor_start_block);
    le64 bv  = stm_store_le64(state->blocks_verified);
    le64 bf  = stm_store_le64(state->blocks_failed);
    le64 br  = stm_store_le64(state->blocks_repaired);
    le64 bu  = stm_store_le64(state->blocks_unrepairable);
    le64 rp  = stm_store_le64(state->ranges_processed);
    le64 sc  = stm_store_le64(state->snapshot_cursor);
    memcpy(out + 8,  csb.v, 8);
    memcpy(out + 16, bv.v,  8);
    memcpy(out + 24, bf.v,  8);
    memcpy(out + 32, br.v,  8);
    memcpy(out + 40, bu.v,  8);
    memcpy(out + 48, rp.v,  8);
    memcpy(out + 56, sc.v,  8);
}

void stm_ub_scrub_state_unpack(const uint8_t in[64],
                                 stm_ub_scrub_state *out)
{
    out->scrub_state = in[0];
    le16 cd;
    memcpy(cd.v, in + 2, 2);
    out->cursor_device_id = stm_load_le16(cd);
    le64 csb, bv, bf, br, bu, rp, sc;
    memcpy(csb.v, in + 8,  8);
    memcpy(bv.v,  in + 16, 8);
    memcpy(bf.v,  in + 24, 8);
    memcpy(br.v,  in + 32, 8);
    memcpy(bu.v,  in + 40, 8);
    memcpy(rp.v,  in + 48, 8);
    memcpy(sc.v,  in + 56, 8);
    out->cursor_start_block  = stm_load_le64(csb);
    out->blocks_verified     = stm_load_le64(bv);
    out->blocks_failed       = stm_load_le64(bf);
    out->blocks_repaired     = stm_load_le64(br);
    out->blocks_unrepairable = stm_load_le64(bu);
    out->ranges_processed    = stm_load_le64(rp);
    out->snapshot_cursor     = stm_load_le64(sc);
}
