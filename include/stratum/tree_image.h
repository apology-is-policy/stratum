/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tree_image.h -- the image on the disk of an index that lives in memory.
 *
 * The allocators, the allocator roots and the dataset, snapshot and CAS
 * indexes hold their whole content in memory; what is on the disk is made of
 * it at a commit and read once at a mount. An image is an engine tree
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
 * Before format v38 these trees were written whole at each commit
 * (btree_store.h). An image loads one of those too: it is then empty, with
 * everything touched, and the first commit that lands frees the old tree. A
 * root says which form its tree has, wherever it is stored: a pool's version
 * cannot, for the reservation of the first commit names the old trees, and a
 * device that was away keeps an old one for as long as it is.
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
#include <stratum/tree_home.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define STM_TREE_IMAGE_KEY_MAX 32u

/* The number an image's nodes are sealed under, so that none passes for a node
 * of another tree. A dataset's engine takes the dataset's id: ids end below. */
#define STM_TREE_IMAGE_ID_MIN          (UINT64_MAX - 15u)
#define STM_TREE_IMAGE_ID_ALLOC_ROOTS  (STM_TREE_IMAGE_ID_MIN + 0u)

/* What an image asks of the index it belongs to. Every key has key_len bytes;
 * keys sort as bytes. */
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
    bool     old;               /* written whole, before v38 */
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
    stm_tree_image_root was;        /* an old tree, until a commit has replaced it */
    stm_tree_home       home;       /* ... and its places */

    stm_tree_image_keys touched;
    stm_tree_image_keys flight;     /* the open flush's keys */
    bool                all;
    bool                flight_all;

    bool                open;       /* a flush awaits finalize or abort */
    bool                rebuilt;    /* ... which wrote the tree anew */
    bool                loading;
    bool                finalizing;
    bool                read_failed;

    stm_tree_image_places nodes;    /* the durable tree's, ascending */
    stm_tree_image_places fresh;    /* the open flush's own */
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

/* Read the tree at `root`: `cb` for each record, ascending; its nonzero answer
 * ends the load with STM_ECORRUPT. After it the image is that tree and nothing
 * is touched; or, of an old tree, the image is empty and everything is. On an
 * error it is as init left it. */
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

/* The root to name: the last one that landed, or the old tree's before that. */
void stm_tree_image_root_get(const stm_tree_image *im, stm_tree_image_root *out);

/* Read the tree at that root from the device, every node of it. */
STM_MUST_USE
stm_status stm_tree_image_verify(const stm_tree_image *im);

/* Each place of the tree at that root, for the mount's reconcile. */
void stm_tree_image_mark(const stm_tree_image *im, stm_reconcile_mark_fn fn,
                         void *ctx);

/* At most this many nodes are reserved by the next flush when `puts` more
 * records come and `dels` go before it, each record at most `val_max` bytes.
 * But for a flush that meets a leaf it cannot read: that one needs the room of
 * the whole tree, and fails without it. */
STM_MUST_USE
stm_status stm_tree_image_bound(stm_tree_image *im, uint64_t puts,
                                uint64_t dels, size_t val_max,
                                uint64_t *out_nodes);

/* Every record against the durable image and back, and the places against its
 * nodes: for tests and the check build. STM_ECORRUPT when they differ. Not with
 * a flush open. */
STM_MUST_USE
stm_status stm_tree_image_check(stm_tree_image *im);

#ifdef STRATUM_BUILD_TESTING_HOOKS
/* From the `after`-th on, every allocation of an image fails; -1: none. */
void stm_tree_image_fail_alloc_for_test(int64_t after);
#endif

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_TREE_IMAGE_H */
