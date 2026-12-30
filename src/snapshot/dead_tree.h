/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * dead_tree.h -- what only snapshots still name: one engine tree a pool.
 *
 * An entry is a block the live tree of its dataset let go of while a snapshot
 * named it. It was `born` in one generation and `died` in a later one, and a
 * snapshot captured at T names it for ever exactly when born < T <= died. So
 * the entry says by itself who may hold it and never moves: a snapshot that
 * goes leaves nothing to rewrite, only entries nobody holds any longer. Those
 * are the ones between its neighbours P and N: died in [T(own), T(N)) and
 * born at or after T(P). (dead_tree.tla.)
 *
 *     key    kind u8 | dataset be64 | died be64 | born be64 | what
 *            what: the address be64, or a cold chunk's hash[32]
 *     value  nothing, or how many cold records with these gens (le64)
 *
 * The kind comes first so that a mount reads the nodes and passes the rest
 * over, and born before the address so that what a delete frees of one death
 * lies together.
 *
 * Private to the snapshot index, whose lock covers every call.
 */
#ifndef STRATUM_SNAPSHOT_DEAD_TREE_H
#define STRATUM_SNAPSHOT_DEAD_TREE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <stratum/btree_engine.h>
#include <stratum/engine_store.h>
#include <stratum/tree_image.h>
#include <stratum/types.h>

#define STM_DEAD_HASH_LEN 32u
#define STM_DEAD_KEY_MAX  (25u + STM_DEAD_HASH_LEN)

/* In the order a collector takes them: a node it frees is what the next commit
 * writes with. */
enum {
    STM_DEAD_NODE  = 1,     /* of a dataset's tree: stm_bootstrap_free */
    STM_DEAD_BLOCK = 2,     /* of data: stm_alloc_free */
    STM_DEAD_COLD  = 3,     /* a record's reference to a chunk: stm_cas_deref */
};

typedef struct {
    uint8_t  kind;
    uint64_t dataset_id;
    uint64_t died;
    uint64_t born;
    uint64_t paddr;                     /* a node, a block */
    uint8_t  hash[STM_DEAD_HASH_LEN];   /* a cold chunk */
    uint64_t count;                     /* its records; 1 for the others */
} stm_dead_entry;

typedef struct stm_dead_tree {
    stm_btree_engine     *eng;          /* NULL: made or opened when wanted */
    stm_engine_store_ctx  store;        /* the engine's: does not move */
    stm_btree_crypt_ctx   cx;
    stm_tree_image_root   durable;      /* paddr 0: no tree */
    stm_tree_image_root   next;         /* the open flush's */
    bool                  open;         /* a flush awaits finalize or abort */
    bool                  nodes;        /* some were put since the last commit */
    bool                  lost;         /* a flush failed: it wrote, so something was */
    uint64_t              damaged;      /* nodes and entries struck out since the load */
    uint64_t              again;        /* nodes that read after all, since then */
    bool                  grown;        /* one did since the last commit, and what is
                                         * under it is in nobody's count until the next */
    bool                  waits;        /* the last commit left finds that it does not
                                         * prove: the device did not take it */
    /* Entries that cannot be, met by a reading that strikes nothing out: the next
     * mend's. No more are kept; what is over is met again at the next mount. */
    struct { uint8_t *key; size_t len; } bad[64];
    size_t                n_bad;
#ifdef STRATUM_BUILD_TESTING_HOOKS
    stm_status            fail_next_put;
    stm_status            fail_next_read;
    stm_status            fail_reads;   /* every one */
    stm_status            fail_take;
    uint64_t              fail_take_in; /* 0: none; 1: the next */
    uint32_t              fail_debts;   /* so many, each with STM_EIO */
#endif
} stm_dead_tree;

/* Entries of one kind and dataset with died in [died_lo, died_hi] and born at
 * or after born_lo. */
typedef struct {
    uint8_t  kind;
    uint64_t dataset_id;
    uint64_t died_lo, died_hi;
    uint64_t born_lo;
} stm_dead_range;

/* A place between two entries: it stays good while entries come and go. */
typedef struct {
    uint8_t key[STM_DEAD_KEY_MAX];
    size_t  len;
    bool    end;
} stm_dead_place;

/* Where the tree lives. Again when the owner's storage or key is set anew. */
void stm_dead_tree_place(stm_dead_tree *t, stm_bootstrap *boot, stm_bdev *bdev,
                         const stm_btree_crypt_ctx *cx);
/* The tree at `root` (paddr 0: none). Reads nothing. */
void stm_dead_tree_load(stm_dead_tree *t, const stm_tree_image_root *root);
void stm_dead_tree_close(stm_dead_tree *t);

/* In memory until the next flush. A second record of a chunk with the same gens
 * counts one more; a node or a block is there once, and again is STM_EINVAL.
 * Damaged nodes in its way go out of the tree, as with STM_DEAD_CUT. */
STM_MUST_USE
stm_status stm_dead_tree_put(stm_dead_tree *t, const stm_dead_entry *e);
/* The entry whole, whatever its count. STM_ECORRUPT if it is not there. */
STM_MUST_USE
stm_status stm_dead_tree_take(stm_dead_tree *t, const stm_dead_entry *e);

/* What a reading does about a damaged node (stm_btree_engine_go_past_unreadable),
 * and about an entry that cannot be. Any other error ends every reading. */
typedef enum {
    STM_DEAD_STOP,      /* the reading ends with its error */
    STM_DEAD_PASS,      /* it is counted, what it held is not told of, and it is the
                         * next mend's */
    STM_DEAD_STRIKE,    /* the entry goes out of the tree. The node ends the reading
                         * with STM_ECORRUPT, and is a later mend's */
    STM_DEAD_CUT,       /* it goes out of the tree, with what it held: only the
                         * space of what that names is lost. For who cannot wait */
} stm_dead_damage;

/* Whether something damaged was found that is in the tree still: a node, or an entry
 * that cannot be. */
bool stm_dead_tree_broken(const stm_dead_tree *t);
/* Whether a node was found since the last commit the device took: one that writes has to
 * come before the next mend, or no device was asked for anything between the two. */
bool stm_dead_tree_wants_commit(const stm_dead_tree *t);
/* Whether a mend has something to look at now. */
bool stm_dead_tree_mends(const stm_dead_tree *t);
/* `most` of those at the most, the entries first: nothing else comes to one under a
 * present snapshot's deaths. An entry goes. A node found since that commit stays, and
 * what the device answers is asked again after one: a node that reads now is in the tree
 * as before, and one that does not goes out of it. Once one read again none is looked at
 * before the next commit. *spent: how many were
 * looked at, *again: how many nodes of them read, both also on an error. */
STM_MUST_USE
stm_status stm_dead_tree_mend(stm_dead_tree *t, uint64_t most, uint64_t *spent,
                              uint64_t *again);

void stm_dead_place_first(const stm_dead_range *r, stm_dead_place *at);
/* The death `at` stands in: whatever the range has of earlier ones was read.
 * Not for one at the end. */
uint64_t stm_dead_place_died(const stm_dead_place *at);
/* The next entries of `r` from `at` on, up to `cap`, in the order of their
 * keys. Entries of the range's deaths born before born_lo are passed over, not
 * read: a new place in the tree for each death that has some, and *seeks of
 * them at most, which it counts down; so does each node taken out. So *n may be
 * 0 before at->end. `passed` (STM_DEAD_PASS only) goes up by the nodes and the
 * entries passed over. */
STM_MUST_USE
stm_status stm_dead_tree_read(stm_dead_tree *t, const stm_dead_range *r,
                              stm_dead_place *at, uint64_t *seeks,
                              stm_dead_damage damage, uint64_t *passed,
                              stm_dead_entry *out, size_t cap, size_t *n);
/* The same for every entry of one kind, of every dataset; *n is 0 at the end only. `at`
 * begins with length 0. */
STM_MUST_USE
stm_status stm_dead_tree_read_kind(stm_dead_tree *t, uint8_t kind, stm_dead_place *at,
                                   uint64_t *passed, stm_dead_entry *out,
                                   size_t cap, size_t *n);

/* The three phases of a commit. A flush with nothing changed answers the
 * durable root and writes nothing. A flush that fails opens nothing, and the tree
 * is the durable one again.
 *
 * An abort goes back to the durable tree if a flush had written, and also if
 * nodes were put: their engine went back, and names them again. True: what was
 * put and taken since the last commit is lost, blocks among it that the
 * allocators were told of, and the caller's session is over. False: all of it
 * stands for the next flush. */
STM_MUST_USE
stm_status stm_dead_tree_flush(stm_dead_tree *t, uint64_t gen,
                               stm_tree_image_root *out);
/* `took`: the device the tree is on has the commit, and is there: only then may what was
 * found damaged before it go after it (stm_dead_tree_mend). */
STM_MUST_USE
stm_status stm_dead_tree_finalize(stm_dead_tree *t, bool took);

/* Gives back the memory of every leaf that nothing has changed since it was read or written. */
void stm_dead_tree_forget_leaves(stm_dead_tree *t);
bool stm_dead_tree_abort(stm_dead_tree *t);

/* Each node of the durable tree, once. */
STM_MUST_USE
stm_status stm_dead_tree_walk_nodes(stm_dead_tree *t, stm_btree_engine_paddr_cb cb,
                                    void *ctx);
STM_MUST_USE
stm_status stm_dead_tree_verify(const stm_dead_tree *t);
/* What the next flush writes: stm_btree_engine_debt_get. A node that does not read
 * is left out, and what would reach into it fails until a cut took it out. */
STM_MUST_USE
stm_status stm_dead_tree_debt(stm_dead_tree *t, stm_btree_engine_debt *out);

/* Leaf bytes an entry takes at most. */
uint64_t stm_dead_tree_entry_bytes(void);

#endif /* STRATUM_SNAPSHOT_DEAD_TREE_H */
