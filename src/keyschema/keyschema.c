/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Key-schema sub-tree implementation (Phase 4 chunk P4-4a).
 *
 *   see include/stratum/keyschema.h for the public surface.
 *   see ARCHITECTURE §7.7.3 for the committed on-disk design.
 *
 * On disk the schema is a stm_btree_store tree in its plaintext form,
 * rewritten whole by each commit that finds it changed: one leaf of about
 * 106 PQ-wrapped keys, or an internal root over up to
 * STM_BTREE_STORE_LEAVES_MAX leaves (about 160 000 keys). In RAM it is an
 * array sorted by (dataset_id, key_id).
 *
 * Plaintext + Merkle-covered: a node's bp_csum is its own BLAKE3 self-csum
 * (stm_btree_store_serialize_plain), the root's is in the uberblock's
 * ub_key_schema header.
 */

#include <stratum/keyschema.h>
#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btnode.h>
#include <stratum/btree_store.h>
#include <stratum/crypto.h>
#include <stratum/super.h>

#include <stdlib.h>
#include <string.h>

/* Entry in RAM. Owns its wrapped blob. */
typedef struct {
    uint64_t              dataset_id;
    uint64_t              key_id;
    stm_keyschema_state   state;
    stm_keyschema_wrapper wrapper;    /* TLY-A3-keyslot — how blob is sealed */
    uint8_t               *wrapped;
    size_t                wrapped_len;
    /* TLY-A3-keyslot-wrap: corvus dataset-path binding. Non-empty
     * iff wrapper == STM_KS_WRAPPER_CORVUS. Fixed array (no malloc);
     * calloc zeroes it so a fresh non-CORVUS entry has len 0. */
    uint8_t               corvus_dataset_path[STM_KEYSCHEMA_CORVUS_PATH_MAX];
    size_t                corvus_dataset_path_len;
} ks_entry;

/* The nodes of one tree, by paddr. */
typedef struct {
    uint64_t *v;
    size_t    n;
    size_t    cap;
} ks_nodes;

struct stm_keyschema {
    stm_bdev       *bdev;     /* borrowed */
    stm_bootstrap  *boot;     /* borrowed */

    ks_entry      **v;        /* count entries, by (dataset_id, key_id) */
    size_t          count;
    size_t          cap;
    uint64_t        bytes;    /* ks_entry_bytes over the entries */

    /* Last-committed root paddr + csum, and the header version its shape
     * asks for; 0/zeros before any commit. */
    uint64_t        root_paddr;
    uint8_t         root_csum[32];
    uint32_t        root_version;

    /* `nodes`: that root's tree, kept so that no commit reads it back to
     * free it: the entries are all in RAM, and the commit that rewrites
     * them is what mends a node gone bad on the device. `fresh`: what the
     * load or commit under way has read or reserved (KS_STORE_VT). */
    ks_nodes        nodes;
    ks_nodes        fresh;

    /* R14b P2-1: dirty flag. True when the in-RAM entries have
     * diverged from the durably-persisted root (i.e., a mutation
     * happened that isn't yet on disk). When clean (no mutations
     * since last commit), `stm_keyschema_commit` short-circuits and
     * returns the cached root without reserving
     * a fresh paddr — this makes commit-retry idempotent.
     *
     * Why this matters: if sync_commit returns STM_EQUORUM and the
     * caller retries, a non-idempotent commit would allocate a
     * NEW paddr and produce DIFFERENT ub_key_schema bytes across
     * the two attempts. Different bytes on different devices at
     * the same target_gen violate quorum.tla's ContentQuorumAtGen
     * invariant and in the worst case (3 retries, rotating
     * single-device successes) brick the pool with STM_EQUORUM at
     * mount. Symmetric with stm_alloc_commit's R7c P2-5
     * optimization.
     *
     * Lifecycle:
     *   - stm_keyschema_create: dirty=true (fresh in-RAM state
     *     needs first-ever persistence).
     *   - stm_keyschema_load_at: dirty=false (loaded == durable).
     *   - Every mutation (insert_wrapped / rotate / mark_pruning /
     *     prune / purge_dataset): dirty=true.
     *   - stm_keyschema_commit: dirty=false on success. */
    bool            dirty;
};

/* ========================================================================= */
/* Key / value codec.                                                         */
/* ========================================================================= */

/* Key: 16 bytes big-endian (dataset_id || key_id). BE so lex-byte
 * ordering matches numeric, same pattern as allocator-tree keys. */
static void encode_key(uint64_t dataset_id, uint64_t key_id, uint8_t out[16])
{
    for (int i = 0; i < 8; i++) {
        out[i]     = (uint8_t)(dataset_id >> ((7 - i) * 8));
        out[i + 8] = (uint8_t)(key_id     >> ((7 - i) * 8));
    }
}

static void decode_key(const uint8_t in[16],
                         uint64_t *out_dataset_id, uint64_t *out_key_id)
{
    uint64_t ds = 0, kid = 0;
    for (int i = 0; i < 8; i++) {
        ds  = (ds  << 8) | in[i];
        kid = (kid << 8) | in[i + 8];
    }
    *out_dataset_id = ds;
    *out_key_id     = kid;
}

/* Value: state(1) || flags(1) || wrapper_identity(1) ||
 * corvus_path_len(1) || reserved(4) || corvus_dataset_path(variable)
 * || wrapped(variable). Total bytes = 8 + corvus_path_len + wrapped_len.
 *
 * TLY-A3-keyslot (STM_UB_VERSION 26 -> 27): byte [2] — previously
 * part of the 6-byte reserved block, always written zero — carries
 * the `wrapper_identity` tag.
 *
 * TLY-A3-keyslot-wrap (STM_UB_VERSION 27 -> 28): byte [3] — also
 * previously reserved-zero — carries `corvus_dataset_path_len`, and
 * the path bytes are stored immediately after the 8-byte header,
 * BEFORE the wrapped blob. A CORVUS slot MUST carry a non-empty path
 * (corvus's AEAD-AD-bound identity, STRATUM-API-V1.md §5.10); every
 * other wrapper MUST carry a zero-length path. The version bump
 * gates the layout change: a v27 binary has no corvus_path_len
 * concept and would mis-slice the value, so it refuses a v28 pool. */
#define KS_VAL_HDR_LEN  8u

/* R148 P2-1: the corvus dataset-path length is persisted as a single
 * value byte — `encode_val` writes `out[3] = (uint8_t)corvus_path_len`,
 * `decode_val` reads `in[3]`. A cap above 255 would silently truncate
 * the stored length; pin the relationship at compile time. */
_Static_assert(STM_KEYSCHEMA_CORVUS_PATH_MAX <= 255u,
               "corvus_path_len is encoded as a single u8 value byte");

static void encode_val(stm_keyschema_state state,
                         stm_keyschema_wrapper wrapper,
                         const uint8_t *corvus_path, size_t corvus_path_len,
                         const void *wrapped, size_t wrapped_len,
                         uint8_t *out)
{
    out[0] = (uint8_t)state;
    out[1] = 0;                               /* flags — none yet      */
    out[2] = (uint8_t)wrapper;                /* wrapper_identity      */
    out[3] = (uint8_t)corvus_path_len;        /* TLY-A3-keyslot-wrap   */
    memset(out + 4, 0, 4);                    /* reserved              */
    if (corvus_path_len > 0)
        memcpy(out + KS_VAL_HDR_LEN, corvus_path, corvus_path_len);
    if (wrapped_len > 0)
        memcpy(out + KS_VAL_HDR_LEN + corvus_path_len, wrapped, wrapped_len);
}

static stm_status decode_val(const uint8_t *in, size_t in_len,
                                stm_keyschema_state *out_state,
                                stm_keyschema_wrapper *out_wrapper,
                                const uint8_t **out_corvus_path,
                                size_t *out_corvus_path_len,
                                const uint8_t **out_wrapped, size_t *out_wrapped_len)
{
    if (in_len < KS_VAL_HDR_LEN) return STM_ECORRUPT;
    uint8_t st = in[0];
    if (st != STM_KS_STATE_CURRENT &&
        st != STM_KS_STATE_RETIRED &&
        st != STM_KS_STATE_PRUNING) return STM_ECORRUPT;
    /* wrapper_identity (byte [2]): must be a known kind. 0 == LEGACY
     * is the pre-TLY-A3 default (the reserved byte was zero). Any
     * value outside {LEGACY, PASSPHRASE, JANUS, CORVUS} on a node
     * that already passed the Merkle/self-csum check is a format
     * violation, not tamper — refuse as STM_ECORRUPT. */
    uint8_t wr = in[2];
    if (wr != STM_KS_WRAPPER_LEGACY &&
        wr != STM_KS_WRAPPER_PASSPHRASE &&
        wr != STM_KS_WRAPPER_JANUS &&
        wr != STM_KS_WRAPPER_CORVUS) return STM_ECORRUPT;
    /* TLY-A3-keyslot-wrap: corvus_dataset_path_len (byte [3], 0..255
     * by type). The path must fit inside the value before the
     * wrapped blob. */
    size_t pl = in[3];
    /* R148 P2-1: bound the on-disk path-len byte against the named cap,
     * not merely the implicit uint8_t range — `entry_new` memcpy's it
     * into a fixed STM_KEYSCHEMA_CORVUS_PATH_MAX[] entry array, so the
     * cap is load-bearing. Parity with load_cb's
     * `wrapped_len > STM_KEYSCHEMA_WRAPPED_MAX` re-check. */
    if (pl > STM_KEYSCHEMA_CORVUS_PATH_MAX) return STM_ECORRUPT;
    if ((size_t)KS_VAL_HDR_LEN + pl > in_len) return STM_ECORRUPT;
    /* CORVUS <=> path-present consistency. A CORVUS slot without a
     * recorded path could not be UNWRAP'd (corvus needs the binding);
     * a non-CORVUS slot carrying one is a format violation. Either
     * way, on a node that passed the Merkle/self-csum check, refuse
     * as STM_ECORRUPT. */
    if (wr == STM_KS_WRAPPER_CORVUS) {
        if (pl == 0) return STM_ECORRUPT;
    } else {
        if (pl != 0) return STM_ECORRUPT;
    }
    /* flags byte + remaining reserved: no constraints yet. */
    *out_state           = (stm_keyschema_state)st;
    *out_wrapper         = (stm_keyschema_wrapper)wr;
    *out_corvus_path     = (pl > 0) ? (in + KS_VAL_HDR_LEN) : NULL;
    *out_corvus_path_len = pl;
    *out_wrapped         = in + KS_VAL_HDR_LEN + pl;
    *out_wrapped_len     = in_len - KS_VAL_HDR_LEN - pl;
    return STM_OK;
}

/* ========================================================================= */
/* In-RAM array.                                                              */
/* ========================================================================= */

static void entry_free(ks_entry *e)
{
    if (!e) return;
    if (e->wrapped) {
        /* Wrapped already, so the wipe is belt and braces; stm_ct_memzero
         * because a memset before free may be elided (R12 P3-1). */
        stm_ct_memzero(e->wrapped, e->wrapped_len);
        free(e->wrapped);
    }
    free(e);
}

/* A new entry with its own copy of the wrapped bytes and the path. NULL:
 * out of memory. */
static ks_entry *entry_new(uint64_t dataset_id, uint64_t key_id,
                             stm_keyschema_state state,
                             stm_keyschema_wrapper wrapper,
                             const void *wrapped, size_t wrapped_len,
                             const void *corvus_path, size_t corvus_path_len)
{
    ks_entry *e = calloc(1, sizeof *e);
    if (!e) return NULL;
    if (wrapped_len > 0) {
        e->wrapped = malloc(wrapped_len);
        if (!e->wrapped) { free(e); return NULL; }
        memcpy(e->wrapped, wrapped, wrapped_len);
    }
    e->wrapped_len = wrapped_len;
    e->dataset_id  = dataset_id;
    e->key_id      = key_id;
    e->state       = state;
    e->wrapper     = wrapper;
    /* Bounded by STM_KEYSCHEMA_CORVUS_PATH_MAX: validate_corvus_path for a
     * caller's, decode_val for a stored one (R148 P2-1). */
    if (corvus_path_len > 0)
        memcpy(e->corvus_dataset_path, corvus_path, corvus_path_len);
    e->corvus_dataset_path_len = corvus_path_len;
    return e;
}

/* The leaf bytes one entry takes: stm_btnode_leaf_encoded_bytes's
 * per-entry sum for a 16-byte key and an encode_val value. */
static size_t ks_bytes_of(size_t corvus_path_len, size_t wrapped_len)
{
    return STM_BTNODE_ENTRY_HDR_SIZE + 16u + KS_VAL_HDR_LEN
           + corvus_path_len + wrapped_len;
}

static size_t ks_entry_bytes(const ks_entry *e)
{
    return ks_bytes_of(e->corvus_dataset_path_len, e->wrapped_len);
}

#define KS_ENTRY_BYTES_MAX                                                 \
    ((size_t)STM_BTNODE_ENTRY_HDR_SIZE + 16u + KS_VAL_HDR_LEN +            \
     STM_KEYSCHEMA_CORVUS_PATH_MAX + STM_KEYSCHEMA_WRAPPED_MAX)

/* Whether the tree still encodes with `add` bytes in place of `drop`: the
 * commit answers STM_ENOTSUPPORTED past two levels, after the op that grew
 * the schema has returned OK, so the op refuses instead. Leaves pack
 * greedily, so each but the last holds more than PAYLOAD_MAX less one
 * entry: a bound, short of the last leaves by about one part in 80. */
static bool ks_fits(const stm_keyschema *ks, size_t add, size_t drop)
{
    uint64_t bytes  = ks->bytes - drop + add;
    uint64_t leaves = 1u + bytes / (STM_BTNODE_PAYLOAD_MAX
                                    - KS_ENTRY_BYTES_MAX + 1u);
    return leaves <= STM_BTREE_STORE_LEAVES_MAX(16u);
}

/* The position of the first entry at or past (dataset_id, key_id). */
static size_t ks_lower(const stm_keyschema *ks,
                         uint64_t dataset_id, uint64_t key_id)
{
    size_t lo = 0, hi = ks->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        const ks_entry *e = ks->v[mid];
        if (e->dataset_id < dataset_id ||
            (e->dataset_id == dataset_id && e->key_id < key_id))
            lo = mid + 1u;
        else
            hi = mid;
    }
    return lo;
}

/* The entry at (dataset_id, key_id), its position in `*out_pos` (may be
 * NULL; where it would go if absent). NULL if absent. */
static ks_entry *ks_find(const stm_keyschema *ks, uint64_t dataset_id,
                           uint64_t key_id, size_t *out_pos)
{
    size_t i = ks_lower(ks, dataset_id, key_id);
    if (out_pos) *out_pos = i;
    if (i == ks->count || ks->v[i]->dataset_id != dataset_id ||
        ks->v[i]->key_id != key_id)
        return NULL;
    return ks->v[i];
}

/* Make room for one more entry, so that ks_put_at cannot fail. */
static stm_status ks_reserve(stm_keyschema *ks)
{
    if (ks->count < ks->cap) return STM_OK;
    size_t cap = ks->cap ? ks->cap * 2u : 16u;
    ks_entry **v = realloc(ks->v, cap * sizeof *v);
    if (!v) return STM_ENOMEM;
    ks->v   = v;
    ks->cap = cap;
    return STM_OK;
}

static void ks_put_at(stm_keyschema *ks, size_t i, ks_entry *e)
{
    memmove(&ks->v[i + 1u], &ks->v[i], (ks->count - i) * sizeof *ks->v);
    ks->v[i] = e;
    ks->count++;
    ks->bytes += ks_entry_bytes(e);
    ks->dirty = true;
}

/* Remove and free the `n` entries from position `i`. */
static void ks_drop(stm_keyschema *ks, size_t i, size_t n)
{
    if (n == 0) return;
    for (size_t k = i; k < i + n; k++) {
        ks->bytes -= ks_entry_bytes(ks->v[k]);
        entry_free(ks->v[k]);
    }
    memmove(&ks->v[i], &ks->v[i + n], (ks->count - i - n) * sizeof *ks->v);
    ks->count -= n;
    ks->dirty = true;
}

/* ========================================================================= */
/* Lifecycle.                                                                 */
/* ========================================================================= */

stm_status stm_keyschema_create(stm_bdev *d, stm_bootstrap *boot,
                                  stm_keyschema **out_ks)
{
    if (!d || !boot || !out_ks) return STM_EINVAL;
    stm_keyschema *ks = calloc(1, sizeof *ks);
    if (!ks) return STM_ENOMEM;
    ks->bdev = d;
    ks->boot = boot;
    /* R14b P2-1: fresh handle needs a durable root on first commit. */
    ks->dirty = true;
    *out_ks = ks;
    return STM_OK;
}

stm_status stm_keyschema_open(stm_bdev *d, stm_bootstrap *boot,
                                stm_keyschema **out_ks)
{
    return stm_keyschema_create(d, boot, out_ks);
}

void stm_keyschema_close(stm_keyschema *ks)
{
    if (!ks) return;
    ks_drop(ks, 0, ks->count);
    free(ks->v);
    free(ks->nodes.v);
    free(ks->fresh.v);
    free(ks);
}

/* ========================================================================= */
/* Store: the schema's nodes, whole bootstrap units on device 0. A load      */
/* reads each node of its tree once (btree_store.h) and a commit reserves     */
/* each once, so `fresh` ends as the tree's nodes.                            */
/* ========================================================================= */

/* Make room for one more node, so that the add after it cannot fail. */
static stm_status ks_nodes_room(ks_nodes *l)
{
    if (l->n < l->cap) return STM_OK;
    size_t cap = l->cap ? l->cap * 2u : 8u;
    uint64_t *v = realloc(l->v, cap * sizeof *v);
    if (!v) return STM_ENOMEM;
    l->v   = v;
    l->cap = cap;
    return STM_OK;
}

static stm_status ks_nodes_free(stm_keyschema *ks, const ks_nodes *l,
                                  uint64_t free_gen)
{
    stm_status first = STM_OK;
    for (size_t i = 0; i < l->n; i++) {
        stm_status s = stm_bootstrap_free(ks->boot, l->v[i],
                                            STM_BOOTSTRAP_UNIT_BLOCKS,
                                            free_gen);
        if (first == STM_OK) first = s;
    }
    return first;
}

/* `fresh` is the root's tree now. */
static void ks_nodes_take(stm_keyschema *ks)
{
    ks_nodes was = ks->nodes;
    ks->nodes = ks->fresh;
    ks->fresh = was;
}

static stm_status ks_store_reserve(void *ctx, uint64_t *out_paddr)
{
    stm_keyschema *ks = ctx;
    stm_status s = ks_nodes_room(&ks->fresh);
    if (s == STM_OK)
        s = stm_bootstrap_reserve(ks->boot, STM_BOOTSTRAP_UNIT_BLOCKS,
                                    /*hint_paddr=*/0, out_paddr);
    if (s == STM_OK) ks->fresh.v[ks->fresh.n++] = *out_paddr;
    return s;
}

static stm_status ks_store_free(void *ctx, uint64_t paddr, uint64_t free_gen)
{
    stm_keyschema *ks = ctx;
    return stm_bootstrap_free(ks->boot, paddr, STM_BOOTSTRAP_UNIT_BLOCKS,
                                free_gen);
}

static stm_status ks_store_read(void *ctx, uint64_t paddr, void *buf,
                                  size_t len)
{
    stm_keyschema *ks = ctx;
    if (stm_paddr_device(paddr) != 0) return STM_EINVAL;
    stm_status s = ks_nodes_room(&ks->fresh);
    if (s != STM_OK) return s;
    ks->fresh.v[ks->fresh.n++] = paddr;
    return stm_bdev_read(ks->bdev, stm_paddr_offset(paddr) * STM_UB_SIZE,
                           buf, len);
}

static stm_status ks_store_write(void *ctx, uint64_t paddr, const void *buf,
                                   size_t len)
{
    stm_keyschema *ks = ctx;
    if (stm_paddr_device(paddr) != 0) return STM_EINVAL;
    return stm_bdev_write(ks->bdev, stm_paddr_offset(paddr) * STM_UB_SIZE,
                            buf, len);
}

static const stm_btree_store_vtable KS_STORE_VT = {
    .reserve = ks_store_reserve,
    .free    = ks_store_free,
    .write   = ks_store_write,
    .read    = ks_store_read,
};

/* The header version a tree of this shape is written under: a build that
 * knows one leaf only refuses a version 2 pool, and reads every other. */
static uint32_t ks_version_for(bool internal)
{
    return internal ? STM_UB_KEY_SCHEMA_VERSION_TREE
                    : STM_UB_KEY_SCHEMA_VERSION;
}

/* ========================================================================= */
/* Load / commit.                                                             */
/* ========================================================================= */

typedef struct {
    stm_keyschema *ks;
    stm_status     err;
} load_ctx;

/* One entry of the tree, in key order (stm_btree_store_deserialize_plain
 * refuses any other). */
static int load_cb(const void *key, size_t key_len,
                    const void *value, size_t value_len, void *ctx_)
{
    load_ctx *lc = ctx_;
    if (key_len != 16) { lc->err = STM_ECORRUPT; return 1; }

    uint64_t dataset_id = 0, key_id = 0;
    decode_key(key, &dataset_id, &key_id);

    stm_keyschema_state state = STM_KS_STATE_INVALID;
    stm_keyschema_wrapper wrapper = STM_KS_WRAPPER_LEGACY;
    const uint8_t *corvus_path = NULL;
    size_t corvus_path_len = 0;
    const uint8_t *wrapped = NULL;
    size_t wrapped_len = 0;
    lc->err = decode_val(value, value_len, &state, &wrapper,
                           &corvus_path, &corvus_path_len,
                           &wrapped, &wrapped_len);
    if (lc->err == STM_OK && wrapped_len > STM_KEYSCHEMA_WRAPPED_MAX)
        lc->err = STM_ECORRUPT;
    if (lc->err == STM_OK) lc->err = ks_reserve(lc->ks);
    if (lc->err != STM_OK) return 1;

    ks_entry *e = entry_new(dataset_id, key_id, state, wrapper,
                              wrapped, wrapped_len,
                              corvus_path, corvus_path_len);
    if (!e) { lc->err = STM_ENOMEM; return 1; }
    ks_put_at(lc->ks, lc->ks->count, e);
    return 0;
}

stm_status stm_keyschema_load_at(stm_keyschema *ks, uint64_t root_paddr,
                                   const uint8_t expected_csum[32],
                                   uint32_t version)
{
    if (!ks) return STM_EINVAL;
    if (root_paddr == 0) return STM_OK;    /* empty schema (fresh pool) */
    if (!expected_csum || ks->count != 0) return STM_EINVAL;

    load_ctx lc = { .ks = ks };
    bool internal = false;
    ks->fresh.n = 0;
    stm_status s = stm_btree_store_deserialize_plain(
        root_paddr, expected_csum, &KS_STORE_VT, ks, load_cb, &lc, &internal);
    if (s == STM_OK) s = lc.err;
    /* The version is the shape's (ks_version_for); a header that says
     * otherwise is not one a commit wrote. */
    if (s == STM_OK && version != ks_version_for(internal)) s = STM_ECORRUPT;
    if (s != STM_OK) {
        ks_drop(ks, 0, ks->count);
        return s;
    }

    ks_nodes_take(ks);
    ks->root_paddr   = root_paddr;
    ks->root_version = version;
    memcpy(ks->root_csum, expected_csum, 32);
    /* R14b P2-1: loaded-from-disk state matches durable root. Clean. */
    ks->dirty = false;
    return STM_OK;
}

stm_status stm_keyschema_commit(stm_keyschema *ks, uint64_t committed_gen,
                                  uint64_t *out_root_paddr,
                                  uint8_t out_root_csum[32],
                                  uint32_t *out_version)
{
    if (!ks || !out_root_paddr || !out_root_csum || !out_version)
        return STM_EINVAL;

    /* R14b P2-1: if in-RAM state hasn't changed since last commit,
     * return the cached root without re-persisting.
     * Makes commit-retry idempotent: consecutive sync_commit calls
     * between mutations produce byte-identical ub_key_schema bytes
     * across every device, preventing the content-divergence bug
     * caught by quorum.tla under IdempotentRetry=FALSE. */
    if (!ks->dirty && ks->root_paddr != 0) goto out;

    /* The keys and values, one buffer: an entry's leaf bytes less its
     * header. An empty schema is one empty leaf, so callers always have a
     * valid bptr for the uberblock. */
    size_t n = ks->count;
    size_t kv_len = (size_t)ks->bytes - n * STM_BTNODE_ENTRY_HDR_SIZE;
    stm_btnode_entry *entries = calloc(n + 1u, sizeof *entries);
    uint8_t *kv = malloc(kv_len + 1u);
    if (!entries || !kv) {
        free(entries); free(kv);
        return STM_ENOMEM;
    }
    size_t off = 0;
    for (size_t i = 0; i < n; i++) {
        const ks_entry *e = ks->v[i];
        size_t vlen = KS_VAL_HDR_LEN + e->corvus_dataset_path_len
                        + e->wrapped_len;
        encode_key(e->dataset_id, e->key_id, kv + off);
        encode_val(e->state, e->wrapper,
                     e->corvus_dataset_path, e->corvus_dataset_path_len,
                     e->wrapped, e->wrapped_len, kv + off + 16u);
        entries[i].key       = kv + off;
        entries[i].key_len   = 16u;
        entries[i].value     = kv + off + 16u;
        entries[i].value_len = vlen;
        off += 16u + vlen;
    }

    uint64_t new_paddr = 0;
    uint8_t  new_csum[32];
    bool     internal = false;
    ks->fresh.n = 0;
    stm_status s = stm_btree_store_serialize_plain(
        entries, n, committed_gen, /*tree_id=*/0u, &KS_STORE_VT, ks,
        &new_paddr, new_csum, &internal);
    /* R148 P3-1: the encoded values are wiped before the heap has them. */
    stm_ct_memzero(kv, kv_len);
    free(kv);
    free(entries);
    if (s != STM_OK) return s;

    /* Defer-free the prior tree. On a failure the new one goes instead
     * (R10 P2-1), and the root stands for the retry: two trees claimed and
     * neither recorded would leak one more on each. Frees of the prior
     * tree's nodes already made are made again by the retry
     * (stm_bootstrap_free answers OK for the same reservation). */
    s = ks_nodes_free(ks, &ks->nodes, committed_gen);
    if (s != STM_OK) {
        (void)ks_nodes_free(ks, &ks->fresh, committed_gen);
        return s;
    }

    ks_nodes_take(ks);
    ks->root_paddr   = new_paddr;
    ks->root_version = ks_version_for(internal);
    memcpy(ks->root_csum, new_csum, 32);
    /* R14b P2-1: persisted; clean until next mutation. */
    ks->dirty = false;
out:
    *out_root_paddr = ks->root_paddr;
    *out_version    = ks->root_version;
    memcpy(out_root_csum, ks->root_csum, 32);
    return STM_OK;
}

stm_status stm_keyschema_get_root(const stm_keyschema *ks,
                                    uint64_t *out_root_paddr,
                                    uint8_t out_root_csum[32])
{
    if (!ks || !out_root_paddr) return STM_EINVAL;
    *out_root_paddr = ks->root_paddr;
    if (out_root_csum) memcpy(out_root_csum, ks->root_csum, 32);
    return STM_OK;
}

stm_status stm_keyschema_reconcile_mark(stm_keyschema *ks,
                                          stm_reconcile_mark_fn fn, void *ctx)
{
    if (!ks || !fn) return STM_EINVAL;
    for (size_t i = 0; i < ks->nodes.n; i++)
        fn(ctx, ks->nodes.v[i], STM_BOOTSTRAP_UNIT_BLOCKS);
    return STM_OK;
}

void stm_keyschema_store_bytes(const stm_keyschema *ks, uint64_t *out_bytes,
                                 uint64_t *out_entry_max)
{
    if (out_bytes)     *out_bytes     = ks ? ks->bytes : 0u;
    if (out_entry_max) *out_entry_max = KS_ENTRY_BYTES_MAX;
}

/* ========================================================================= */
/* Entry manipulation.                                                        */
/* ========================================================================= */

/* TLY-A3-keyslot-wrap: validate the corvus dataset-path against the
 * wrapper. STM_KS_WRAPPER_CORVUS REQUIRES a path (non-NULL,
 * 1..STM_KEYSCHEMA_CORVUS_PATH_MAX); every other wrapper REQUIRES
 * none (NULL, length 0). Shared by insert_wrapped + rotate. */
static stm_status validate_corvus_path(stm_keyschema_wrapper wrapper,
                                          const char *corvus_dataset_path,
                                          size_t corvus_dataset_path_len)
{
    if (wrapper == STM_KS_WRAPPER_CORVUS) {
        if (!corvus_dataset_path ||
            corvus_dataset_path_len == 0 ||
            corvus_dataset_path_len > STM_KEYSCHEMA_CORVUS_PATH_MAX)
            return STM_EINVAL;
        /* R148 P2-2: refuse control bytes + embedded NUL in the corvus
         * dataset path at the layer no producer can bypass. The path
         * travels the corvus wire and lands in line-oriented
         * /ctl/events logs (R99 P2-1 line-injection doctrine). The
         * stratumd CLI also pre-checks for a clean operator-facing
         * error, but a future /ctl/ keyslot verb or any direct SDK
         * caller inherits the refusal here. UTF-8 multi-byte (>= 0x80)
         * passes unchanged. */
        for (size_t i = 0; i < corvus_dataset_path_len; i++) {
            unsigned char c = (unsigned char)corvus_dataset_path[i];
            if (c < 0x20u || c == 0x7Fu) return STM_EINVAL;
        }
    } else {
        if (corvus_dataset_path != NULL || corvus_dataset_path_len != 0)
            return STM_EINVAL;
    }
    return STM_OK;
}

stm_status stm_keyschema_insert_wrapped(stm_keyschema *ks,
                                          uint64_t dataset_id,
                                          uint64_t key_id,
                                          stm_keyschema_state state,
                                          stm_keyschema_wrapper wrapper,
                                          const void *wrapped, size_t wrapped_len,
                                          const char *corvus_dataset_path,
                                          size_t corvus_dataset_path_len)
{
    if (!ks) return STM_EINVAL;
    if (wrapped_len > 0 && !wrapped) return STM_EINVAL;
    if (wrapped_len > STM_KEYSCHEMA_WRAPPED_MAX) return STM_ERANGE;
    if (wrapper != STM_KS_WRAPPER_LEGACY &&
        wrapper != STM_KS_WRAPPER_PASSPHRASE &&
        wrapper != STM_KS_WRAPPER_JANUS &&
        wrapper != STM_KS_WRAPPER_CORVUS) return STM_EINVAL;
    stm_status pv = validate_corvus_path(wrapper, corvus_dataset_path,
                                            corvus_dataset_path_len);
    if (pv != STM_OK) return pv;
    /* R12 P2-4: the public insert path is narrowed to CURRENT only.
     * RETIRED / PRUNING transitions go through stm_keyschema_rotate /
     * _mark_pruning (both of which enforce the legal state machine
     * per key_schema.tla). The on-disk load path creates entries
     * directly (`load_cb`) without going through this
     * primitive, so mount-time rehydration of RETIRED / PRUNING
     * entries still works. */
    if (state != STM_KS_STATE_CURRENT) return STM_EINVAL;

    size_t pos = 0;
    ks_entry *existing = ks_find(ks, dataset_id, key_id, &pos);
    if (!ks_fits(ks, ks_bytes_of(corvus_dataset_path_len, wrapped_len),
                 existing ? ks_entry_bytes(existing) : 0u))
        return STM_ENOSPC;
    if (!existing) {
        stm_status rs = ks_reserve(ks);
        if (rs != STM_OK) return rs;
    }

    ks_entry *e = entry_new(dataset_id, key_id, state, wrapper,
                              wrapped, wrapped_len,
                              corvus_dataset_path, corvus_dataset_path_len);
    if (!e) return STM_ENOMEM;
    if (existing) ks_drop(ks, pos, 1u);
    ks_put_at(ks, pos, e);
    return STM_OK;
}

stm_status stm_keyschema_lookup(const stm_keyschema *ks,
                                  uint64_t dataset_id, uint64_t key_id,
                                  stm_keyschema_state *out_state,
                                  stm_keyschema_wrapper *out_wrapper,
                                  void *out_wrapped, size_t out_cap,
                                  size_t *out_len)
{
    if (!ks) return STM_EINVAL;
    const ks_entry *e = ks_find(ks, dataset_id, key_id, NULL);
    if (!e) return STM_ENOENT;
    if (out_state)   *out_state   = e->state;
    if (out_wrapper) *out_wrapper = e->wrapper;
    if (out_len)     *out_len     = e->wrapped_len;
    if (out_wrapped) {
        if (out_cap < e->wrapped_len) return STM_ERANGE;
        if (e->wrapped_len > 0)
            memcpy(out_wrapped, e->wrapped, e->wrapped_len);
    }
    return STM_OK;
}

stm_status stm_keyschema_get_corvus_path(const stm_keyschema *ks,
                                           uint64_t dataset_id,
                                           uint64_t key_id,
                                           char *out_path, size_t out_cap,
                                           size_t *out_len)
{
    if (!ks || !out_len) return STM_EINVAL;
    const ks_entry *e = ks_find(ks, dataset_id, key_id, NULL);
    if (!e) return STM_ENOENT;
    *out_len = e->corvus_dataset_path_len;
    if (out_path) {
        if (out_cap < e->corvus_dataset_path_len) return STM_ERANGE;
        if (e->corvus_dataset_path_len > 0)
            memcpy(out_path, e->corvus_dataset_path,
                     e->corvus_dataset_path_len);
    }
    return STM_OK;
}

/* The dataset's one CURRENT entry. STM_ENOENT if none, STM_ECORRUPT if
 * more than one. */
static stm_status ks_find_current(const stm_keyschema *ks,
                                    uint64_t dataset_id, ks_entry **out)
{
    ks_entry *found = NULL;
    for (size_t i = ks_lower(ks, dataset_id, 0);
         i < ks->count && ks->v[i]->dataset_id == dataset_id; i++) {
        if (ks->v[i]->state != STM_KS_STATE_CURRENT) continue;
        if (found) return STM_ECORRUPT;
        found = ks->v[i];
    }
    if (!found) return STM_ENOENT;
    *out = found;
    return STM_OK;
}

stm_status stm_keyschema_lookup_current(const stm_keyschema *ks,
                                          uint64_t dataset_id,
                                          uint64_t *out_key_id,
                                          stm_keyschema_wrapper *out_wrapper,
                                          void *out_wrapped, size_t out_cap,
                                          size_t *out_len)
{
    if (!ks) return STM_EINVAL;
    ks_entry *e = NULL;
    stm_status s = ks_find_current(ks, dataset_id, &e);
    if (s != STM_OK) return s;
    if (out_key_id) *out_key_id = e->key_id;
    return stm_keyschema_lookup(ks, dataset_id, e->key_id, NULL, out_wrapper,
                                  out_wrapped, out_cap, out_len);
}

size_t stm_keyschema_count(const stm_keyschema *ks)
{
    return ks ? ks->count : 0u;
}

/* ========================================================================= */
/* Rotation + retired-key sweeper (P4-4c).                                    */
/* ========================================================================= */

/* The position past the dataset's last entry, whatever its state. */
static size_t ks_dataset_end(const stm_keyschema *ks, uint64_t dataset_id)
{
    return dataset_id == UINT64_MAX ? ks->count
                                    : ks_lower(ks, dataset_id + 1u, 0);
}

stm_status stm_keyschema_next_key_id(const stm_keyschema *ks,
                                       uint64_t dataset_id,
                                       uint64_t *out_next_key_id)
{
    if (!ks || !out_next_key_id) return STM_EINVAL;
    size_t end = ks_dataset_end(ks, dataset_id);
    if (end == 0 || ks->v[end - 1u]->dataset_id != dataset_id) {
        *out_next_key_id = 0;
        return STM_OK;
    }
    /* Wraparound defense. A realistic pool will hit dozens of
     * rotations over a lifetime; UINT64_MAX reservations is
     * unreachable but the clamp keeps types honest. */
    if (ks->v[end - 1u]->key_id == UINT64_MAX) return STM_ERANGE;
    *out_next_key_id = ks->v[end - 1u]->key_id + 1u;
    return STM_OK;
}

stm_status stm_keyschema_rotate(stm_keyschema *ks,
                                  uint64_t dataset_id,
                                  uint64_t new_key_id,
                                  stm_keyschema_wrapper wrapper,
                                  const void *wrapped, size_t wrapped_len,
                                  const char *corvus_dataset_path,
                                  size_t corvus_dataset_path_len,
                                  uint64_t *out_old_key_id)
{
    if (!ks || !out_old_key_id) return STM_EINVAL;
    if (wrapped_len == 0 || !wrapped) return STM_EINVAL;
    if (wrapped_len > STM_KEYSCHEMA_WRAPPED_MAX) return STM_ERANGE;
    if (wrapper != STM_KS_WRAPPER_LEGACY &&
        wrapper != STM_KS_WRAPPER_PASSPHRASE &&
        wrapper != STM_KS_WRAPPER_JANUS &&
        wrapper != STM_KS_WRAPPER_CORVUS) return STM_EINVAL;
    stm_status s = validate_corvus_path(wrapper, corvus_dataset_path,
                                           corvus_dataset_path_len);
    if (s != STM_OK) return s;

    /* Strict monotonicity: caller must pass the expected next id. A
     * mismatch indicates a lost-update race or buggy caller; either
     * way the safe response is to reject before we mutate anything. */
    uint64_t expect_next = 0;
    s = stm_keyschema_next_key_id(ks, dataset_id, &expect_next);
    if (s != STM_OK) return s;
    if (new_key_id != expect_next) return STM_EINVAL;

    ks_entry *old_current = NULL;
    s = ks_find_current(ks, dataset_id, &old_current);
    if (s != STM_OK) return s;
    if (!ks_fits(ks, ks_bytes_of(corvus_dataset_path_len, wrapped_len), 0u))
        return STM_ENOSPC;

    /* Everything that can fail comes before the first change, so that a
     * failure leaves the dataset its CURRENT. */
    s = ks_reserve(ks);
    if (s != STM_OK) return s;
    ks_entry *e = entry_new(dataset_id, new_key_id, STM_KS_STATE_CURRENT,
                              wrapper, wrapped, wrapped_len,
                              corvus_dataset_path, corvus_dataset_path_len);
    if (!e) return STM_ENOMEM;
    ks_put_at(ks, ks_dataset_end(ks, dataset_id), e);
    old_current->state = STM_KS_STATE_RETIRED;
    *out_old_key_id = old_current->key_id;
    return STM_OK;
}

stm_status stm_keyschema_mark_pruning(stm_keyschema *ks,
                                        uint64_t dataset_id,
                                        uint64_t key_id)
{
    if (!ks) return STM_EINVAL;
    ks_entry *e = ks_find(ks, dataset_id, key_id, NULL);
    if (!e) return STM_ENOENT;
    if (e->state != STM_KS_STATE_RETIRED) return STM_EINVAL;
    e->state = STM_KS_STATE_PRUNING;
    ks->dirty = true;
    return STM_OK;
}

stm_status stm_keyschema_prune(stm_keyschema *ks,
                                 uint64_t dataset_id,
                                 uint64_t key_id)
{
    if (!ks) return STM_EINVAL;
    size_t pos = 0;
    ks_entry *e = ks_find(ks, dataset_id, key_id, &pos);
    if (!e) return STM_ENOENT;
    if (e->state != STM_KS_STATE_PRUNING) return STM_EINVAL;
    ks_drop(ks, pos, 1u);
    return STM_OK;
}

stm_status stm_keyschema_purge_dataset(stm_keyschema *ks, uint64_t dataset_id,
                                       size_t *out_removed)
{
    if (out_removed) *out_removed = 0;
    if (!ks) return STM_EINVAL;
    size_t first = ks_lower(ks, dataset_id, 0);
    size_t n = ks_dataset_end(ks, dataset_id) - first;
    ks_drop(ks, first, n);
    if (out_removed) *out_removed = n;
    return STM_OK;
}

stm_status stm_keyschema_iter(const stm_keyschema *ks,
                                stm_keyschema_iter_cb cb, void *ctx)
{
    if (!ks || !cb) return STM_EINVAL;
    for (size_t i = 0; i < ks->count; i++) {
        const ks_entry *e = ks->v[i];
        int r = cb(e->dataset_id, e->key_id, e->state, e->wrapper,
                    e->wrapped, e->wrapped_len, ctx);
        if (r != 0) return (stm_status)r;
    }
    return STM_OK;
}
