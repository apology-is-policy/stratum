/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * tree_home.h — where an index's tree lives: one device's bootstrap pool.
 *
 * The allocator, the allocator roots, the dataset, snapshot and CAS indexes
 * and the key schema each hold their whole content in RAM and write one
 * tree of it (btree_store.h) in bootstrap units on one device. A home is
 * the store vtable over that device, and the paddrs of the tree's nodes. A
 * commit frees the tree it replaces from those paddrs and reads none of it:
 * a node gone bad on the device cannot stop the commit that would write it
 * anew.
 *
 * Not locked: the owning index's lock covers it.
 */
#ifndef STRATUM_TREE_HOME_H
#define STRATUM_TREE_HOME_H

#include <stddef.h>
#include <stdint.h>

#include <stratum/block.h>
#include <stratum/bootstrap.h>
#include <stratum/btree_store.h>
#include <stratum/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t *v;
    size_t    n;
    size_t    cap;
} stm_tree_nodes;

typedef struct {
    stm_bootstrap *boot;        /* borrowed */
    stm_bdev      *bdev;        /* borrowed */
    uint16_t       device_id;   /* stamped into every paddr (R15 F1) */
    stm_tree_nodes nodes;       /* the committed root's tree */
    stm_tree_nodes fresh;       /* the one a load reads or a commit writes */
} stm_tree_home;

/* The vtable of a commit or a verify, and that of a load, whose every read
 * is a node of the tree (btree_store reads each once). Both take the home
 * as their context. */
extern const stm_btree_store_vtable STM_TREE_HOME_VT;
extern const stm_btree_store_vtable STM_TREE_HOME_LOAD_VT;

/* Before a load, a serialize or a verify: the device, and nothing fresh. */
void stm_tree_home_begin(stm_tree_home *h, stm_bootstrap *boot, stm_bdev *bdev,
                         uint16_t device_id);

/* The fresh tree is the committed one. */
void stm_tree_home_take(stm_tree_home *h);

/* Defer-free the committed tree, or the fresh one, at `free_gen`. Every node
 * is tried; the first refusal is answered. Freeing a node again answers OK
 * (bootstrap.h), so a commit's retry may free the committed tree once more. */
STM_MUST_USE
stm_status stm_tree_home_free_nodes(stm_tree_home *h, uint64_t free_gen);
STM_MUST_USE
stm_status stm_tree_home_free_fresh(stm_tree_home *h, uint64_t free_gen);

/* Report each node of the committed tree to the mount's reconcile. */
void stm_tree_home_mark(const stm_tree_home *h, stm_reconcile_mark_fn fn,
                        void *ctx);

/* The two lists; the tree on the device stays. */
void stm_tree_home_close(stm_tree_home *h);

#ifdef __cplusplus
}
#endif

#endif /* STRATUM_TREE_HOME_H */
