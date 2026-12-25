/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tree_image.h -- the image on the disk of an index that lives in memory.
 *
 * The allocators, the allocator roots, the dataset, snapshot and CAS indexes,
 * the key schema and the repair log hold their whole content in memory; what is
 * on the disk is made of it at a commit and read once at a mount. An image is an engine tree
 * (btree_engine.h) and the set of keys touched since the last commit: a commit
 * writes those keys and no others.
 *
 * Cover, on which everything rests: a key whose record in memory is not the one
 * of the last durable image is touched, or in the flush that is open, or
 * everything counts as touched. (tree_image.tla.)
 *
 * The records are the truth. A flush that fails, an abort, and a leaf that no
 * longer reads lose nothing: the keys are touched again, and in the last case
 * the whole tree is written anew.
 *
 * Not locked: the owning index's lock covers it. A source's callbacks run
 * under that lock, inside flush.
 */
#ifndef STRATUM_TREE_IMAGE_H
#define STRATUM_TREE_IMAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btree_engine.h>
#include <stratum/btree_store.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define STM_TREE_IMAGE_KEY_MAX 32u

/* The number each node of an image has in its sealed header, so that none passes
 * for a node of another tree. A dataset's engine takes the dataset's id: ids end
 * below. */
#define STM_TREE_IMAGE_ID_MIN          (UINT64_MAX - 15u)
#define STM_TREE_IMAGE_ID_ALLOC_ROOTS  (STM_TREE_IMAGE_ID_MIN + 0u)
#define STM_TREE_IMAGE_ID_DATASETS     (STM_TREE_IMAGE_ID_MIN + 1u)
#define STM_TREE_IMAGE_ID_SNAPSHOTS    (STM_TREE_IMAGE_ID_MIN + 2u)
#define STM_TREE_IMAGE_ID_CAS          (STM_TREE_IMAGE_ID_MIN + 3u)
#define STM_TREE_IMAGE_ID_ALLOC        (STM_TREE_IMAGE_ID_MIN + 4u)
#define STM_TREE_IMAGE_ID_KEYSCHEMA    (STM_TREE_IMAGE_ID_MIN + 5u)
#define STM_TREE_IMAGE_ID_REPAIR_LOG   (STM_TREE_IMAGE_ID_MIN + 6u)
#define STM_TREE_IMAGE_ID_DEAD         (STM_TREE_IMAGE_ID_MIN + 7u)  /* src/snapshot/dead_tree.h */

/* Keys sort as bytes: a number goes into one with its high byte first. */
static inline void stm_tree_image_key_put(uint8_t *out, uint64_t v, size_t len)
{
    while (len-- > 0) {
        out[len] = (uint8_t)v;
        v >>= 8;
    }
}

static inline uint64_t stm_tree_image_key_get(const uint8_t *in, size_t len)
{
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) v = v << 8 | in[i];
    return v;
}

/* What an image asks of the index it belongs to. Every key has key_len bytes. */
typedef struct {
    size_t key_len;
    /* The record `key` stands for now, valid until the next call; STM_ENOENT
     * when there is none. Any other answer fails the flush. */
    stm_status (*record)(void *owner, const uint8_t *key, const void **out_val,
                         size_t *out_len);
    /* `put` for every key there is, ascending; stops at the first answer that
     * is not STM_OK and returns it. `put` calls record. */
    stm_status (*each)(void *owner,
                       stm_status (*put)(void *ctx, const uint8_t *key),
                       void *ctx);
    uint64_t (*count)(void *owner);     /* how many keys there are */
} stm_tree_image_source;

typedef struct {
    uint64_t *v;
    uint8_t  *gone;             /* freed by the commit that is open */
    size_t    n;
    size_t    cap;
} stm_tree_image_places;

typedef struct {
    uint8_t *v;                 /* n keys, one after the other */
    size_t   n;
    size_t   cap;
} stm_tree_image_keys;

typedef struct {
    uint64_t paddr;             /* 0: there is none */
    uint64_t gen;
    uint8_t  csum[32];
} stm_tree_image_root;

typedef struct {
    const stm_tree_image_source *src;
    void                        *owner;
    uint64_t                     tree_id;

    stm_bootstrap      *boot;       /* borrowed */
    stm_bdev           *bdev;       /* borrowed */
    uint16_t            device_id;  /* stamped into every paddr */
    stm_btree_crypt_ctx cx;

    stm_btree_engine   *eng;        /* NULL: made or opened when wanted */
    stm_tree_image_root durable;
    stm_tree_image_root next;       /* the open flush's */

    stm_tree_image_keys touched;
    stm_tree_image_keys flight;     /* the open flush's keys */
    bool                all;
    bool                flight_all;

    bool                open;       /* a flush awaits finalize or abort */
    bool                kept;       /* ... or the commit's retry */
    bool                rebuilt;    /* ... which wrote the tree anew */
    bool                loading;
    bool                finalizing;
    bool                read_failed;

    stm_tree_image_places nodes;    /* the durable tree's, ascending */
    stm_tree_image_places fresh;    /* the open flush's own */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    uint64_t last_keys, last_nodes; /* put or taken out, reserved: the last flush's */
#endif
} stm_tree_image;

/* An image of nothing, everything touched. */
void stm_tree_image_init(stm_tree_image *im, const stm_tree_image_source *src,
                         void *owner, uint64_t tree_id);

/* Where the tree lives. Before the first load or flush; again when the owner's
 * device handles change, with no flush open. */
void stm_tree_image_place(stm_tree_image *im, stm_bootstrap *boot,
                          stm_bdev *bdev, uint16_t device_id,
                          const stm_btree_crypt_ctx *cx);

void stm_tree_image_close(stm_tree_image *im);

/* The record of `key` changed, came or went. Cannot fail: without memory for
 * the note, everything counts as touched. */
void stm_tree_image_touch(stm_tree_image *im, const uint8_t *key);
void stm_tree_image_touch_all(stm_tree_image *im);
bool stm_tree_image_due(const stm_tree_image *im);

/* Read the tree at `root`: `cb` for each record, its key above the last one's
 * and of key_len bytes. A tree with another key, and a nonzero answer of `cb`,
 * end the load with STM_ECORRUPT. After it the image is that tree and nothing is
 * touched. On an error the image is as init left it. */
STM_MUST_USE
stm_status stm_tree_image_load(stm_tree_image *im,
                               const stm_tree_image_root *root,
                               stm_btree_engine_iter_cb cb, void *ctx);

/* Write what is due under `gen` and answer the root it would have. The durable
 * root stands until finalize. With nothing due it answers the durable root and
 * writes nothing. Each success is to be followed by one finalize or abort. An
 * error leaves no flush open and nothing forgotten. */
STM_MUST_USE
stm_status stm_tree_image_flush(stm_tree_image *im, uint64_t gen,
                                stm_tree_image_root *out);

/* The last uberblock has its quorum. */
STM_MUST_USE
stm_status stm_tree_image_finalize(stm_tree_image *im);

/* It has not: the durable root stands and the flush's keys are touched. */
void stm_tree_image_abort(stm_tree_image *im);

/* It has not, but it or an attempt before it at this generation may stand on
 * some device, and the retry has to write the same one again: the flush stays
 * open, and the next flush answers its root when nothing was touched since and
 * the generation is the same. Any other flush aborts it first. Its nodes are not
 * written again, so they have to be durable: `durable` says that this attempt's
 * are. If not, only a flush kept before stays, whether this attempt asked for it
 * or failed first, and any other is aborted. */
void stm_tree_image_keep(stm_tree_image *im, bool durable);

/* Read the durable tree back from the device, every node of it. */
STM_MUST_USE
stm_status stm_tree_image_verify(const stm_tree_image *im);

/* Each place of the durable tree, for the mount's reconcile. */
void stm_tree_image_mark(const stm_tree_image *im, stm_reconcile_mark_fn fn,
                         void *ctx);

/* An image between two flushes, for the admission to price the next ones from
 * without asking it again. */
typedef struct {
    stm_btree_engine_debt debt;     /* the durable tree's */
    uint64_t records;               /* the index has now */
    uint64_t due;                   /* keys the next flush would settle now */
    bool     all;                   /* ... or every one, in this tree or a new one */
    uint64_t rec_bytes;             /* leaf bytes a record takes at most */
    uint64_t rec_spill;             /* nodes besides the leaf, at most */
#ifdef STRATUM_BUILD_TESTING_HOOKS
    uint64_t last_keys, last_nodes; /* the last flush's (stm_tree_image) */
#endif
} stm_tree_image_size;

/* Keys touched before a flush. Touching a key twice is one, and counting it
 * twice is safe. */
typedef struct {
    uint64_t adds;      /* that may have a record then which the tree has
                         * not, or one of another length */
    uint64_t edits;     /* whose record goes, or stays as long as it is: one
                         * out of line that gets shorter may come back inline,
                         * and takes more of its leaf */
    uint64_t leaves;    /* not 0: the edits' keys lie in so many of the durable
                         * tree's leaves (stm_tree_image_one_leaf); 0: in as many
                         * as there are edits */
    bool     tail;      /* no edits, and each key, those due with them, lies
                         * past the last the tree has */
} stm_tree_image_claim;

/* The size now, no record longer than `val_max` bytes. STM_EBUSY with a flush
 * open. A tree that does not read is one the next flush writes anew. */
STM_MUST_USE
stm_status stm_tree_image_measure(stm_tree_image *im, size_t val_max,
                                  stm_tree_image_size *out);

/* Whether the measured image's durable tree has `a` and `b`, a <= b, in one leaf,
 * or would. False too where that cannot be told. */
bool stm_tree_image_one_leaf(stm_tree_image *im, const uint8_t *a,
                             const uint8_t *b);

/* At most this many nodes are reserved by the next flush, the claim touched
 * before it. But for a flush that meets a leaf it cannot read: that one needs
 * the room of the whole tree, and fails without it. */
uint64_t stm_tree_image_size_bound(const stm_tree_image_size *z,
                                   const stm_tree_image_claim *c);

/* The size after that flush has landed, at most; answers how many more nodes
 * the image has then. All others it wrote took the place of one it freed. */
uint64_t stm_tree_image_size_after(const stm_tree_image_size *z,
                                   const stm_tree_image_claim *c,
                                   stm_tree_image_size *out);

/* Whether every record is the durable image's, and none is there besides, and
 * the places are those of its nodes: for tests. An error is one of reading.
 * STM_EBUSY with a flush open or something due. */
STM_MUST_USE
stm_status stm_tree_image_check(stm_tree_image *im, bool *out_same);

/* realloc, for an image and for the records an owner reads with it. */
void *stm_tree_image_realloc(void *was, size_t bytes);

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* From the `after`-th on, each of those fails; -1: none. */
void stm_tree_image_fail_alloc_for_test(int64_t after);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_TREE_IMAGE_H */
