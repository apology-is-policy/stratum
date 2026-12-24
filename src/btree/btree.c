/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Bε-tree — single-threaded implementation (Phase 2a).
 *
 * Structure:
 *   - Leaves hold sorted (key, value) entries.
 *   - Internal nodes hold sorted (pivot key, child*) pairs plus an
 *     unsorted message buffer.
 *   - Inserts append a message to the root's buffer (if root is internal).
 *     Messages flush to children when the buffer exceeds target_messages.
 *   - Splits propagate upward; if the root splits, a new internal root is
 *     created above.
 *   - A change that answers an error changed nothing. Handing messages down and
 *     splitting only keep the nodes small: where the memory for it is missing a
 *     node stays over its target, right as it is, until a later change.
 *
 * This file is deliberately single-threaded. Concurrency (Bw-tree deltas +
 * MVCC) layers on top in a sibling TU per ARCHITECTURE §3.4. Keeping the
 * data-structure logic isolated makes both easier to reason about — the
 * single-threaded path is the spec for what the concurrent path must
 * accomplish.
 */
#include <stratum/btree.h>

#include "node.h"

#include <stdlib.h>
#include <string.h>

/* ========================================================================= */
/* Tree handle                                                                */
/* ========================================================================= */

struct stm_btree {
    stm_bt_node   *root;
    stm_btree_opts opts;
    uint64_t       n_entries;          /* maintained incrementally */
};

stm_btree_opts stm_btree_opts_default(void)
{
    return (stm_btree_opts){
        .target_entries  = 64,
        .target_messages = 16,
    };
}

stm_status stm_btree_new(const stm_btree_opts *opts, stm_btree **out)
{
    if (!out) return STM_EINVAL;
    stm_btree *t = calloc(1, sizeof *t);
    if (!t) return STM_ENOMEM;
    t->opts = opts ? *opts : stm_btree_opts_default();
    if (t->opts.target_entries  < 4) t->opts.target_entries  = 4;
    if (t->opts.target_messages < 1) t->opts.target_messages = 1;
    *out = t;
    return STM_OK;
}

void stm_btree_free(stm_btree *t)
{
    if (!t) return;
    stm_bt_node_free(t->root);
    free(t);
}

/* ========================================================================= */
/* Leaf operations                                                            */
/* ========================================================================= */

/* Insert or overwrite (key, value) in a sorted leaf. Returns STM_OK.
 * Assumes capacity is already available: callers must have called
 * stm_bt_node_grow_entries prior if nentries might equal entries_cap. */
static stm_status leaf_upsert(stm_bt_node *leaf,
                              const void *key, size_t key_len,
                              const void *value, size_t value_len,
                              bool *out_overwrote)
{
    bool found;
    uint32_t idx = stm_bt_entry_lower_bound(leaf->entries, leaf->nentries,
                                             key, key_len, &found);
    if (out_overwrote) *out_overwrote = found;

    if (found) {
        /* Overwrite value. */
        uint8_t *new_val = stm_bt_dup_bytes(value, value_len);
        if (!new_val && value_len > 0) return STM_ENOMEM;
        free(leaf->entries[idx].value);
        leaf->entries[idx].value     = new_val;
        leaf->entries[idx].value_len = (uint32_t)value_len;
        return STM_OK;
    }

    /* Insertion. Ensure capacity. */
    stm_status s = stm_bt_node_grow_entries(leaf, leaf->nentries + 1);
    if (s != STM_OK) return s;

    /* Shift entries[idx..] right by one. */
    memmove(&leaf->entries[idx + 1], &leaf->entries[idx],
            (leaf->nentries - idx) * sizeof(stm_bt_entry));

    uint8_t *new_key = stm_bt_dup_bytes(key, key_len);
    uint8_t *new_val = stm_bt_dup_bytes(value, value_len);
    if ((!new_key && key_len > 0) || (!new_val && value_len > 0)) {
        free(new_key); free(new_val);
        /* Undo shift. */
        memmove(&leaf->entries[idx], &leaf->entries[idx + 1],
                (leaf->nentries - idx) * sizeof(stm_bt_entry));
        return STM_ENOMEM;
    }
    leaf->entries[idx] = (stm_bt_entry){
        .key = new_key, .key_len = (uint32_t)key_len,
        .value = new_val, .value_len = (uint32_t)value_len,
    };
    leaf->nentries++;
    return STM_OK;
}

/* Delete a key from a leaf. Returns STM_OK or STM_ENOENT. */
static stm_status leaf_delete(stm_bt_node *leaf,
                              const void *key, size_t key_len,
                              bool *out_deleted)
{
    bool found;
    uint32_t idx = stm_bt_entry_lower_bound(leaf->entries, leaf->nentries,
                                             key, key_len, &found);
    if (!found) {
        if (out_deleted) *out_deleted = false;
        return STM_ENOENT;
    }
    free(leaf->entries[idx].key);
    free(leaf->entries[idx].value);
    memmove(&leaf->entries[idx], &leaf->entries[idx + 1],
            (leaf->nentries - idx - 1) * sizeof(stm_bt_entry));
    leaf->nentries--;
    if (out_deleted) *out_deleted = true;
    return STM_OK;
}

/* Lookup: read-only variant of leaf_upsert. */
static stm_status leaf_lookup(const stm_bt_node *leaf,
                              const void *key, size_t key_len,
                              void *buf, size_t buf_cap,
                              size_t *out_len)
{
    bool found;
    uint32_t idx = stm_bt_entry_lower_bound(leaf->entries, leaf->nentries,
                                             key, key_len, &found);
    if (!found) return STM_ENOENT;

    const stm_bt_entry *e = &leaf->entries[idx];
    if (out_len) *out_len = e->value_len;
    if (buf == NULL || buf_cap == 0) return STM_OK;
    if (e->value_len > buf_cap) return STM_ERANGE;
    memcpy(buf, e->value, e->value_len);
    return STM_OK;
}

/* ========================================================================= */
/* Internal node operations                                                   */
/* ========================================================================= */

static bool node_over(const stm_bt_node *node)
{
    return (stm_bt_node_is_leaf(node) ? node->nentries : node->npivots)
           > node->target_entries;
}

/* Move a node's upper half to a new right sibling; *out_sep, the lowest key there,
 * is the caller's. The memory comes first: refused, the node is as it was. */
static stm_status node_split(stm_bt_node *node, uint8_t **out_sep,
                             uint32_t *out_sep_len, stm_bt_node **out_right)
{
    const bool leaf = stm_bt_node_is_leaf(node);
    const uint32_t mid = (leaf ? node->nentries : node->npivots) / 2;
    const uint32_t rcount = (leaf ? node->nentries : node->npivots) - mid;
    const uint8_t *key = leaf ? node->entries[mid].key : node->pivots[mid].key;
    const uint32_t key_len = leaf ? node->entries[mid].key_len
                                  : node->pivots[mid].key_len;

    stm_bt_node *right = leaf
        ? stm_bt_node_new_leaf(node->target_entries, node->target_messages)
        : stm_bt_node_new_internal(node->target_entries, node->target_messages);
    if (!right) return STM_ENOMEM;
    right->level = node->level;
    stm_status s = leaf ? stm_bt_node_grow_entries(right, rcount)
                        : stm_bt_node_grow_pivots(right, rcount);
    if (s == STM_OK && node->nmsgs > 0)
        s = stm_bt_node_grow_messages(right, node->nmsgs);
    uint8_t *sep = s == STM_OK ? stm_bt_dup_bytes(key, key_len) : NULL;
    if (s == STM_OK && !sep && key_len > 0) s = STM_ENOMEM;
    if (s != STM_OK) {
        stm_bt_node_free(right);
        return s;
    }

    /* The source slots are zeroed so that nothing is freed twice. */
    if (leaf) {
        memcpy(right->entries, &node->entries[mid], rcount * sizeof(stm_bt_entry));
        memset(&node->entries[mid], 0, rcount * sizeof(stm_bt_entry));
        right->nentries = rcount;
        node->nentries  = mid;
    } else {
        memcpy(right->pivots, &node->pivots[mid], rcount * sizeof(stm_bt_pivot));
        memset(&node->pivots[mid], 0, rcount * sizeof(stm_bt_pivot));
        right->npivots = rcount;
        node->npivots  = mid;
    }

    /* Partition the buffered messages by the separator: a message whose
     * key is >= sep belongs to the right sibling's subtree. Leaving it
     * behind routes it through the LEFT node's pivots on the next flush
     * -- the key exceeds every remaining pivot, so it is delivered into
     * the left's LAST child and materializes as a silently out-of-order
     * entry (the #35 allocator-tree corruption: the gap-finder then
     * proposes an occupied start and every extent write fails
     * STM_ECORRUPT). A split-with-live-buffer is reachable because
     * flush_all_recursive flushes a child directly (growing its pivot
     * count past target with no split), and the parent's next flush pass
     * buffers fresh messages into that child before its overflow-split
     * runs. Move (not copy) so ownership transfers; relative order
     * within each side is preserved (append order carries INSERT/DELETE
     * override semantics). */
    uint32_t kept = 0;
    for (uint32_t m = 0; m < node->nmsgs; m++) {
        stm_bt_msg *msg = &node->msgs[m];
        if (stm_bt_key_cmp(msg->key, msg->key_len, sep, key_len) >= 0)
            right->msgs[right->nmsgs++] = *msg;   /* move ownership */
        else
            node->msgs[kept++] = *msg;
    }
    node->nmsgs = kept;

    *out_sep     = sep;
    *out_sep_len = key_len;
    *out_right   = right;
    return STM_OK;
}

/* Split `parent`'s child `ci`; false when the memory for it is missing, with
 * nothing changed. */
static bool split_child(stm_bt_node *parent, uint32_t ci)
{
    uint8_t *sep;
    uint32_t sep_len;
    stm_bt_node *right;
    if (stm_bt_node_grow_pivots(parent, parent->npivots + 1) != STM_OK ||
        node_split(parent->pivots[ci].child, &sep, &sep_len, &right) != STM_OK)
        return false;
    memmove(&parent->pivots[ci + 2], &parent->pivots[ci + 1],
            (parent->npivots - ci - 1) * sizeof(stm_bt_pivot));
    parent->pivots[ci + 1] = (stm_bt_pivot){
        .key = sep, .key_len = sep_len, .child = right,
    };
    parent->npivots++;
    return true;
}

/* The same for the root, under a new one. */
static void split_root(stm_btree *t)
{
    stm_bt_node *top = stm_bt_node_new_internal(t->opts.target_entries,
                                                t->opts.target_messages);
    if (!top) return;
    top->level = (uint16_t)(t->root->level + 1);
    if (stm_bt_node_grow_pivots(top, 2) == STM_OK) {
        top->pivots[0] = (stm_bt_pivot){ .child = t->root };
        top->npivots = 1;
        if (split_child(top, 0)) {
            t->root = top;
            return;
        }
        top->npivots = 0;               /* the root is not top's to free */
    }
    stm_bt_node_free(top);
}

/* Apply one message to a leaf. On insert, overwrites if present. */
static stm_status apply_msg_to_leaf(stm_bt_node *leaf, const stm_bt_msg *m,
                                    int *out_delta /* +1, 0, or -1 */)
{
    switch (m->kind) {
    case STM_BT_MSG_INSERT: {
        bool overwrote = false;
        stm_status s = leaf_upsert(leaf, m->key, m->key_len,
                                   m->value, m->value_len, &overwrote);
        if (s != STM_OK) return s;
        if (out_delta) *out_delta = overwrote ? 0 : +1;
        return STM_OK;
    }
    case STM_BT_MSG_DELETE: {
        bool deleted = false;
        stm_status s = leaf_delete(leaf, m->key, m->key_len, &deleted);
        if (s == STM_ENOENT) {
            if (out_delta) *out_delta = 0;
            return STM_OK;  /* idempotent */
        }
        if (s != STM_OK) return s;
        if (out_delta) *out_delta = deleted ? -1 : 0;
        return STM_OK;
    }
    }
    return STM_EINVAL;
}

/* Append a message to an internal node's buffer (copies key/value). */
static stm_status buffer_append(stm_bt_node *node,
                                stm_bt_msg_kind kind,
                                const void *key, size_t key_len,
                                const void *value, size_t value_len)
{
    stm_status s = stm_bt_node_grow_messages(node, node->nmsgs + 1);
    if (s != STM_OK) return s;

    uint8_t *k = stm_bt_dup_bytes(key, key_len);
    uint8_t *v = (kind == STM_BT_MSG_INSERT) ? stm_bt_dup_bytes(value, value_len)
                                              : NULL;
    if ((!k && key_len > 0) ||
        (kind == STM_BT_MSG_INSERT && !v && value_len > 0)) {
        free(k); free(v);
        return STM_ENOMEM;
    }

    node->msgs[node->nmsgs++] = (stm_bt_msg){
        .kind      = kind,
        .key       = k,
        .key_len   = (uint32_t)key_len,
        .value     = v,
        .value_len = (kind == STM_BT_MSG_INSERT) ? (uint32_t)value_len : 0,
    };
    return STM_OK;
}

static void msg_destroy_contents(stm_bt_msg *m)
{
    free(m->key);
    free(m->value);
    m->key = NULL;
    m->value = NULL;
}

/* Insert a message into an internal node's child: a leaf takes it, an
 * internal node buffers it. */
static stm_status deliver_msg(stm_bt_node *child, const stm_bt_msg *msg)
{
    if (stm_bt_node_is_leaf(child)) {
        return apply_msg_to_leaf(child, msg, NULL);
    }
    return buffer_append(child, msg->kind,
                         msg->key, msg->key_len,
                         msg->value, msg->value_len);
}

/* Hand a node's messages to its children, in append order so that later ones
 * override earlier ones on the same key. On an error the undelivered ones are
 * still buffered here, in their order, and the tree holds what it held. */
static stm_status flush_messages(stm_bt_node *internal)
{
    stm_status s = STM_OK;
    uint32_t done = 0;
    for (; done < internal->nmsgs; done++) {
        stm_bt_msg *m = &internal->msgs[done];
        uint32_t ci = stm_bt_pivot_child_for(internal->pivots, internal->npivots,
                                              m->key, m->key_len);
        s = deliver_msg(internal->pivots[ci].child, m);
        if (s != STM_OK) break;
        msg_destroy_contents(m);
    }
    if (done > 0) {
        internal->nmsgs -= done;
        memmove(internal->msgs, &internal->msgs[done],
                internal->nmsgs * sizeof(stm_bt_msg));
    }

    /* Check children for overflow and recurse; a new right sibling comes next. */
    for (uint32_t ci = 0; ci < internal->npivots; ci++) {
        stm_bt_node *child = internal->pivots[ci].child;
        if (!stm_bt_node_is_leaf(child) &&
            child->nmsgs >= child->target_messages) {
            stm_status cs = flush_messages(child);
            if (s == STM_OK) s = cs;
        }
        while (node_over(child) && split_child(internal, ci)) { }
    }
    return s;
}

/* ========================================================================= */
/* Public ops                                                                 */
/* ========================================================================= */

stm_status stm_btree_insert(stm_btree *t,
                            const void *key, size_t key_len,
                            const void *value, size_t value_len)
{
    if (!t || !key) return STM_EINVAL;

    if (t->root == NULL) {
        t->root = stm_bt_node_new_leaf(t->opts.target_entries,
                                        t->opts.target_messages);
        if (!t->root) return STM_ENOMEM;
    }

    stm_bt_node *root = t->root;
    if (stm_bt_node_is_leaf(root)) {
        bool overwrote = false;
        stm_status s = leaf_upsert(root, key, key_len, value, value_len, &overwrote);
        if (s != STM_OK) return s;
        if (!overwrote) t->n_entries++;
    } else {
        stm_status s = buffer_append(root, STM_BT_MSG_INSERT,
                                     key, key_len, value, value_len);
        if (s != STM_OK) return s;
        t->n_entries++;   /* optimistically -- the key may be there already */
        if (root->nmsgs >= root->target_messages) (void)flush_messages(root);
    }
    if (node_over(root)) split_root(t);
    return STM_OK;
}

/* Lookup descends through message buffers, checking for pending ops on
 * `key` at each internal node (newest-wins), then the leaf. */
stm_status stm_btree_lookup(const stm_btree *t,
                            const void *key, size_t key_len,
                            void *buf, size_t buf_cap,
                            size_t *out_value_len)
{
    if (!t || !key) return STM_EINVAL;
    if (t->root == NULL) return STM_ENOENT;

    const stm_bt_node *node = t->root;
    while (!stm_bt_node_is_leaf(node)) {
        /* Newest-wins: scan buffer in reverse. */
        for (int32_t i = (int32_t)node->nmsgs - 1; i >= 0; i--) {
            const stm_bt_msg *m = &node->msgs[i];
            if (stm_bt_key_cmp(m->key, m->key_len, key, key_len) != 0) continue;
            if (m->kind == STM_BT_MSG_DELETE) return STM_ENOENT;
            /* INSERT: this is the latest known value. */
            if (out_value_len) *out_value_len = m->value_len;
            if (buf == NULL || buf_cap == 0) return STM_OK;
            if (m->value_len > buf_cap) return STM_ERANGE;
            memcpy(buf, m->value, m->value_len);
            return STM_OK;
        }
        /* No message for this key here; descend. */
        uint32_t ci = stm_bt_pivot_child_for(node->pivots, node->npivots,
                                              key, key_len);
        node = node->pivots[ci].child;
    }
    return leaf_lookup(node, key, key_len, buf, buf_cap, out_value_len);
}

stm_status stm_btree_delete(stm_btree *t,
                            const void *key, size_t key_len)
{
    if (!t || !key) return STM_EINVAL;
    if (t->root == NULL) return STM_ENOENT;

    /* Check if the key exists (need this to report ENOENT accurately). */
    size_t dummy;
    stm_status ls = stm_btree_lookup(t, key, key_len, NULL, 0, &dummy);
    if (ls == STM_ENOENT) return STM_ENOENT;
    if (ls != STM_OK) return ls;

    /* Leaf-only shortcut. */
    if (stm_bt_node_is_leaf(t->root)) {
        bool deleted = false;
        stm_status s = leaf_delete(t->root, key, key_len, &deleted);
        if (s == STM_OK && deleted) t->n_entries--;
        return s;
    }

    /* Buffer a delete message; flush may apply it immediately. */
    stm_status s = buffer_append(t->root, STM_BT_MSG_DELETE,
                                 key, key_len, NULL, 0);
    if (s != STM_OK) return s;
    if (t->root->nmsgs >= t->root->target_messages)
        (void)flush_messages(t->root);
    t->n_entries--;
    return STM_OK;
}

/* ------------------------------------------------------------------------- */
/* Scan — Phase 2a: simple recursive in-order walk, filtered by range.        */
/* ------------------------------------------------------------------------- */

typedef struct {
    const void *lo_key; size_t lo_len;
    const void *hi_key; size_t hi_len;
    stm_btree_scan_cb cb;
    void *ctx;
    int stop;
} scan_state;

static int scan_node(const stm_bt_node *node, scan_state *st);

static int scan_leaf(const stm_bt_node *leaf, scan_state *st)
{
    /* lower bound on lo_key. */
    bool found;
    uint32_t start = st->lo_key
        ? stm_bt_entry_lower_bound(leaf->entries, leaf->nentries,
                                    st->lo_key, st->lo_len, &found)
        : 0;
    for (uint32_t i = start; i < leaf->nentries; i++) {
        const stm_bt_entry *e = &leaf->entries[i];
        if (st->hi_key) {
            int c = stm_bt_key_cmp(e->key, e->key_len,
                                    st->hi_key, st->hi_len);
            if (c >= 0) return 1;                   /* past end */
        }
        if (st->cb(e->key, e->key_len, e->value, e->value_len, st->ctx) != 0) {
            st->stop = 1;
            return 1;
        }
    }
    return 0;
}

static int scan_internal(const stm_bt_node *node, scan_state *st)
{
    /* Determine which children overlap [lo, hi).
     *
     * Phase 2a simplification: scan IGNORES pending messages in the
     * buffer. This means scan may report stale values for keys whose
     * buffered messages haven't been flushed. Callers should flush before
     * scanning, or we'll revisit this in Phase 2b alongside delta chains.
     */
    uint32_t start_ci = st->lo_key
        ? stm_bt_pivot_child_for(node->pivots, node->npivots,
                                  st->lo_key, st->lo_len)
        : 0;
    for (uint32_t i = start_ci; i < node->npivots; i++) {
        /* Early-exit if child's keys can't overlap [lo, hi). */
        if (st->hi_key && i + 1 < node->npivots) {
            const stm_bt_pivot *next = &node->pivots[i + 1];
            int c = stm_bt_key_cmp(next->key, next->key_len,
                                    st->hi_key, st->hi_len);
            if (c > 0) {
                /* This child may straddle hi_key; still recurse but the
                 * leaf-level range check terminates. */
            }
        }
        if (scan_node(node->pivots[i].child, st) || st->stop) return 1;
    }
    return 0;
}

static int scan_node(const stm_bt_node *node, scan_state *st)
{
    return stm_bt_node_is_leaf(node) ? scan_leaf(node, st) : scan_internal(node, st);
}

/*
 * Recursively drain every internal node's message buffer so that leaves
 * carry the canonical state. After this, scan can walk the tree without
 * worrying about pending messages.
 *
 * Mutates the tree — logically const (same key/value mapping) but
 * physically a structural change. The public scan API is declared `const
 * stm_btree *` but we cast it away here: for a single-threaded tree, this
 * is safe. The concurrent layer in a later phase will need a different
 * strategy (route messages during the scan traversal).
 */
static stm_status flush_all_recursive(stm_bt_node *node)
{
    if (!node || stm_bt_node_is_leaf(node)) return STM_OK;
    if (node->nmsgs > 0) {
        stm_status s = flush_messages(node);
        if (s != STM_OK) return s;
    }
    for (uint32_t i = 0; i < node->npivots; i++) {
        stm_status s = flush_all_recursive(node->pivots[i].child);
        if (s != STM_OK) return s;
    }
    return STM_OK;
}

stm_status stm_btree_scan(const stm_btree *t,
                          const void *lo_key, size_t lo_key_len,
                          const void *hi_key, size_t hi_key_len,
                          stm_btree_scan_cb cb, void *ctx)
{
    if (!t || !cb) return STM_EINVAL;
    if (t->root == NULL) return STM_OK;    /* empty tree */

    /* Drain pending messages so scan sees a flat view. Single-threaded
     * only — see note on flush_all_recursive. */
    stm_status fs = flush_all_recursive(t->root);
    if (fs != STM_OK) return fs;

    scan_state st = {
        .lo_key = lo_key, .lo_len = lo_key_len,
        .hi_key = hi_key, .hi_len = hi_key_len,
        .cb = cb, .ctx = ctx, .stop = 0,
    };
    (void)scan_node(t->root, &st);
    return STM_OK;
}

/* ========================================================================= */
/* Observability                                                              */
/* ========================================================================= */

static void walk_stats(const stm_bt_node *node, uint32_t depth,
                       stm_btree_stats *s)
{
    if (!node) return;
    s->n_nodes++;
    if (depth + 1 > s->height) s->height = depth + 1;

    if (stm_bt_node_is_leaf(node)) {
        s->n_leaves++;
        for (uint32_t i = 0; i < node->nentries; i++) {
            s->bytes_keys   += node->entries[i].key_len;
            s->bytes_values += node->entries[i].value_len;
        }
    } else {
        s->n_messages_buffered += node->nmsgs;
        for (uint32_t i = 0; i < node->npivots; i++) {
            walk_stats(node->pivots[i].child, depth + 1, s);
        }
    }
}

void stm_btree_stats_of(const stm_btree *t, stm_btree_stats *out)
{
    memset(out, 0, sizeof *out);
    if (!t) return;
    out->n_entries = t->n_entries;
    walk_stats(t->root, 0, out);
}

