#!/usr/bin/env python3
"""Planted faults of the store of the dead (F7c, format v40), in a private copy.
qmut.py WORKDIR [NAME...]; qmut.py check: the anchors only. Suites stop at the first that sees the fault."""
import os,subprocess,sys,time
I=os.environ['TREE']
T='src/snapshot/dead_tree.c'; N='src/snapshot/snapshot.c'; F='src/fs/fs.c'; Y='src/sync/sync.c'; D='src/dataset/dataset.c'; G='src/btree_engine/engine.c'; K='src/cas/cas_index.c'; E='src/btree_engine/engine_store.c'; L='src/sb/mount.c'
M={
'unchanged':[],
# the entries' tree
'born-and-died-swapped':[(T,"dt_head(k, e->kind, e->dataset_id, e->died, e->born);","dt_head(k, e->kind, e->dataset_id, e->born, e->died);",1)],
'count-does-not-add':[(T,"stm_store_le64(had.count + e->count);","stm_store_le64(e->count);",1)],
'a-block-twice':[(T,"        if (found) return STM_EINVAL;\n","",1)],
'nodes-not-noted':[(T,'    if (e->kind == STM_DEAD_NODE) t->nodes = true;\n','',1)],
'takes-what-is-not-there':[(T,"    return s == STM_OK && !found ? STM_ECORRUPT : s;","    return s;",1)],
'older-births-read':[(T,"    if (e.born < r->born_lo) {","    if (e.born + 1u < r->born_lo) {",1)],
'a-full-batch-is-the-end':[(T,"        r->at->len = klen;\n        r->again = true;\n","        r->at->len = klen;\n",1)],
'a-skip-is-the-end':[(T,"dt_head(r->at->key, e.kind, e.dataset_id, e.died, r->born_lo);\n        r->again = true;\n","dt_head(r->at->key, e.kind, e.dataset_id, e.died, r->born_lo);\n",1)],
'damage-ends-a-delete':[(T,'        } else if (damage == STM_DEAD_CUT) {','        } else if (damage == STM_DEAD_CUT && r.cap == 0) {',1)],
'damage-passed-by-a-rollback':[(N,'ops ? STM_DEAD_CUT : STM_DEAD_PASS','ops ? STM_DEAD_PASS : STM_DEAD_PASS',1)],
'any-error-passed-over':[(T,'    if (why != STM_ECORRUPT) return 1;\n    if (r->passed) {','    if (why == STM_OK) return 1;\n    if (r->passed) {',1)],
'a-look-is-not-told-of-a-bad-node':[(T,'    if (r->passed) {\n        ++*r->passed;\n        return 0;\n    }\n    r->met','    if (r->passed) {\n        return 0;\n    }\n    r->met',1)],
'a-mount-sweeps-past-damage':[(N,'    if (s == STM_OK && (passed != 0u || walked != STM_OK)) s = STM_ECORRUPT;\n','',1)],
'last-death-left-out':[(T,"dt_head(hi, r->kind, r->dataset_id, r->died_hi, UINT64_MAX);\n    memset(hi + len, 0xff, sizeof hi - len);","dt_head(hi, r->kind, r->dataset_id, r->died_hi, 0u);\n    memset(hi + len, 0x00, sizeof hi - len);",1)],
'nodes-read-one-only':[(T,"        at->len = 1u;\n    }\n    uint64_t seeks = 1u;\n","        at->len = 1u;\n    } else at->end = true;\n    uint64_t seeks = 1u;\n",1)],
'abort-loses-nothing':[(T,'    const bool lost = wrote || t->nodes || t->lost;','    const bool lost = false && wrote;',1)],
'abort-keeps-the-nodes':[(T,"    else if (t->nodes && !wrote)                                    dt_drop_engine(t);\n","",1)],
'root-stays-the-old':[(T,"    t->durable = t->next;\n","",1)],
'impossible-entry-taken':[(T,"    return dt_entry_ok(e) ? STM_OK : STM_ECORRUPT;","    return STM_OK;",1)],
'no-tree-has-no-end':[(T,"    if (!t->eng && t->durable.paddr == 0) at->end = true;\n    if (at->end) return STM_OK;","    if (at->end || (!t->eng && t->durable.paddr == 0)) return STM_OK;",1)],
# who names a block, and what goes back
'capture-gen-is-in-the-view':[(N,"    return born < txg && txg <= died;","    return born <= txg && txg <= died;",1)],
'death-at-the-capture-is-before-it':[(N,"    return born < txg && txg <= died;","    return born < txg && txg < died;",1)],
'only-the-newest-asked':[(N,"    for (size_t i = 0; i < idx->slots_len; i++) {\n        const snapshot_slot *s = &idx->slots[i];\n        if (s->present && s->e.dataset_id == e->dataset_id &&","    for (size_t i = idx->slots_len ? idx->slots_len - 1u : 0u; i < idx->slots_len; i++) {\n        const snapshot_slot *s = &idx->slots[i];\n        if (s->present && s->e.dataset_id == e->dataset_id &&",1)],
'another-datasets-snapshot-names-it':[(N,"        if (s->present && s->e.dataset_id == e->dataset_id &&\n            capture_names","        if (s->present &&\n            capture_names",1)],
'a-deleted-one-still-names':[(N,"        if (s->present && s->e.dataset_id == e->dataset_id &&\n            capture_names","        if (s->e.dataset_id == e->dataset_id &&\n            capture_names",1)],
'a-delete-owes-nothing':[(N,"        owes_locked(idx, s, STM_DEAD_NODE, idx->slots[s].e.extent_txg);\n","",1)],
'a-delete-owes-no-nodes':[(N,"        owes_locked(idx, s, STM_DEAD_NODE, idx->slots[s].e.extent_txg);\n","        owes_locked(idx, s, STM_DEAD_BLOCK, idx->slots[s].e.extent_txg);\n",1)],
'older-neighbour-forgotten':[(N,"        .born_lo = older ? older->e.extent_txg : 0u,","        .born_lo = older ? 0u : 0u,",1)],
'newer-neighbour-forgotten':[(N,"    if (newer) r.died_hi = newer->e.extent_txg - 1u;","    (void)newer;",1)],
'newer-neighbours-own-death-taken':[(N,"    if (newer) r.died_hi = newer->e.extent_txg - 1u;","    if (newer) r.died_hi = newer->e.extent_txg;",1)],
'cursor-goes-past-a-death':[(N,"            owes_from_locked(idx, i, r.kind, stm_dead_place_died(&at));","            owes_from_locked(idx, i, r.kind, stm_dead_place_died(&at) + 1u);",1)],
'next-kind-from-the-cursor':[(N,"            owes_from_locked(idx, i, (uint8_t)(r.kind + 1u),\n                             idx->slots[i].e.extent_txg);","            owes_from_locked(idx, i, (uint8_t)(r.kind + 1u),\n                             idx->slots[i].at_died);",1)],
'cold-kind-left-out':[(N,"        else if (r.kind != STM_DEAD_COLD)","        else if (r.kind != STM_DEAD_BLOCK)",1)],
'a-failed-take-is-given-back':[(N,"        give_back(idx, batch, took, 0u, ops, ctx);","        give_back(idx, batch, n, 0u, ops, ctx);",1)],
'cursor-not-written':[(N,"    owes_locked(idx, i, kind, died);\n    sp_touch_locked(idx, s->e.snapshot_id);","    owes_locked(idx, i, kind, died);",1)],
'one-that-fails-stops-all':[(N,'            went = true;\n    }\n','            went = true;\n        if (s != STM_OK) break;\n    }\n',1)],
'step-without-an-end':[(N,"        *left  -= cost < *left ? cost : *left;","        (void)cost;\n        *left  -= took < *left ? took : *left;",1)],
'one-deref-for-many':[(N,'ops->deref_cold(ctx, e[i].hash, e[i].count)','ops->deref_cold(ctx, e[i].hash, 1u)',1)],
'nodes-go-to-the-data-allocator':[(N,"ops->free_node(ctx, e[i].paddr);  break;","ops->free_block(ctx, e[i].paddr); break;",1)],
'rollback-frees-the-view':[(N,"            if (ops) give_back(idx, batch, n, txg, ops, ctx);","            if (ops) give_back(idx, batch, n, 0u, ops, ctx);",1)],
'rollback-leaks-the-first-births':[(N,"            if (ops) give_back(idx, batch, n, txg, ops, ctx);","            if (ops) give_back(idx, batch, n, txg + 1u, ops, ctx);",1)],
'rollback-keeps-the-entries':[(N,"            for (size_t i = 0; ops && st == STM_OK && i < n; i++)\n                st = stm_dead_tree_take(&idx->dead, &batch[i]);\n","",1)],
'rollback-forgets-the-capture-gen':[(N,"                         .died_lo = txg, .died_hi = UINT64_MAX };","                         .died_lo = txg + 1u, .died_hi = UINT64_MAX };",1)],
'rollback-leaves-the-owed':[(N,"        if (idx->slots[i].e.dataset_id == idx->slots[s].e.dataset_id &&\n            idx->slots[i].e.snapshot_id > snapshot_id)\n            owes_from_locked(idx, i, 0u, 0u);","        (void)i;",1)],
'rollback-clears-the-older-owed':[(N,"            idx->slots[i].e.snapshot_id > snapshot_id)\n            owes_from_locked","            idx->slots[i].e.snapshot_id != snapshot_id)\n            owes_from_locked",1)],
'link-not-moved':[(N,"        next->e.prev_snap_id = slot->e.prev_snap_id;\n","",1)],
'mount-forgets-the-listed-nodes':[(N,"            fn(ctx, batch[i].paddr, STM_BOOTSTRAP_NODE_BLOCKS);","            if (batch[i].paddr == 0u) fn(ctx, batch[i].paddr, STM_BOOTSTRAP_NODE_BLOCKS);",1)],
'root-not-touched':[(N,"    idx->dead_root = *root;\n    sp_touch_locked(idx, 0u);","    idx->dead_root = *root;",1)],
'lost-lists-not-told':[(N,"    if (stm_dead_tree_abort(&idx->dead)) idx->lists_lost = true;","    (void)stm_dead_tree_abort(&idx->dead);",1)],
# the drops
'node-born-at-no-time':[(D,"        d->snaps, d->dataset_id, paddr, born, d->gen, &frees);","        d->snaps, d->dataset_id, paddr, 0u * born, d->gen, &frees);",1)],
'unlisted-node-not-counted':[(D,"    if (s != STM_OK) stm_snapshot_index_note_retained(d->snaps, /*node=*/true);","    (void)s;",1)],
'unlisted-node-freed':[(D,"    *out_taken = !frees;\n    return STM_OK;\n}","    *out_taken = !frees && s == STM_OK;\n    return STM_OK;\n}",1)],
'clones-node-freed-under-its-origin':[(D,"        *out_taken = !stm_snapshot_index_outside_view(d->snaps,\n                                                      d->origin_snap_id, born);","        *out_taken = false;",1)],
'block-born-at-no-time':[(Y,"                                                       birth_gen, s->current_gen,\n","                                                       0u * birth_gen, s->current_gen,\n",1)],
'chunk-taken-at-no-time':[(Y,"                                                            taken, s->current_gen,\n","                                                            0u * taken, s->current_gen,\n",1)],
'taken-when-the-bytes-were-made':[(Y,"    return e->link_gen > e->gen ? e->link_gen : e->gen;","    return e->gen;",1)],
'unlisted-block-not-counted':[(Y,'    stm_snapshot_index_note_retained(s->snap_idx, false);\n    return STM_OK;','    (void)s;\n    return STM_OK;',1)],
# what it costs
'drops-of-trees-not-claimed':[(Y,'        c.puts = sync_sat_add(sync_sat_mul(g->data_drops, z->copies),\n                              g->tree_drops);','        c.puts = sync_sat_mul(g->data_drops, z->copies);',1)],
'drops-of-data-not-claimed':[(Y,'        c.puts = sync_sat_add(sync_sat_mul(g->data_drops, z->copies),\n                              g->tree_drops);','        c.puts = sync_sat_add(sync_sat_mul(g->data_drops, 0u), g->tree_drops);',1)],
'lists-claimed-without-a-snapshot':[(Y,"    if (z->views != 0u || g->snapshots != 0u)\n        c.puts","        c.puts",1)],
'a-tree-ends-in-one-place':[(Y,"    const uint64_t ends = g->trees > UINT64_MAX / 3u ? UINT64_MAX : 3u * g->trees;","    const uint64_t ends = 0u * g->trees;",1)],
'takes-reach-nothing':[(Y,"                           sync_min(c.dels, g->list_leaves));","                           0u);",1)],
'takes-make-a-tree':[(Y,".dels = z->lists.fresh ? 0 : g->list_takes }",".dels = g->list_takes }",1)],
'a-tree-never-written-is-priced':[(Y,"    return (d->n_put | d->n_del | d->msgs | c->puts | c->dels) != 0u;","    return d != NULL && c != NULL;",1)],
'lists-root-is-no-new-record':[(Y,"lists && z->lists.fresh ? 1u : 0u","0u",1)],
'lists-root-is-no-edit':[(Y,"lists && !z->lists.fresh ? 1u : 0u","0u",1)],
'a-new-snapshot-is-no-view-after':[(Y,"    out->after.views   = sync_sat_add(z->views, g->snapshots);\n","",1)],
'the-lists-root-is-a-view':[(F,"    if (z->views != 0u) {","    if (z->snapshots.records != 0u) {",1)],
'a-load-owes-nothing':[(N,"    atomic_store_explicit(&idx->owing, owing, memory_order_relaxed);","    (void)owing;",1)],
'owing-never-falls':[(N,"kind != 0 ? n + 1u : n - 1u","kind != 0 ? n + 1u : n",1)],
'stats-take-the-lock':[(N,"    out->deleting        = atomic_load_explicit(&idx->owing, memory_order_relaxed);","    must_lock(snap_lock(idx));\n    out->deleting        = atomic_load_explicit(&idx->owing, memory_order_relaxed);\n    must_unlock(snap_lock(idx));",1)],
'unread-is-not-counted':[(T,'    t->damaged += cut;\n    t->again   += again;\n','    t->again   += again;\n',1)],
'an-owing-one-is-no-view':[(N,"        n += idx->slots[i].present || idx->slots[i].at_kind != 0;","        n += idx->slots[i].present;",1)],
'each-node-drops-one':[(F,'    return fs_sat_mul(nodes, 3u);','    return nodes;',1)],
'trees-drop-nothing':[(F,"    out->tree_drops  = fs_sat_add(out->tree_drops, fs_tree_drops(t->nodes));\n","",1)],
'delete-claims-nothing':[(F,"static const stm_sync_store_growth fs_snap_delete_growth = {\n    .snapshot_edits = 2u,","static const stm_sync_store_growth fs_snap_delete_growth = {\n    .snapshot_edits = 0u,",1)],
'step-claims-no-takes':[(F,"        .list_takes  = most, .list_leaves    = 2u * places,","        .list_takes  = 0u * most, .list_leaves    = 0u * places,",1)],
'reserve-without-the-step':[(F,"        stm_sync_meta_price(z, &g, &p);\n        if (p.writes > worst) worst = p.writes;\n    }\n    if (z->clones != 0u) {","        (void)g;\n    }\n    if (z->clones != 0u) {",1)],
'rollback-claims-no-entries':[(F,"        .list_takes = entries, .list_leaves = entries,","        .list_takes = 0u * entries,",1)],
# the steps
'no-step-in-a-commit':[(F,"    (void)fs_lists_step(fs);\n    return fs_sync_commit_only(fs);","    return fs_sync_commit_only(fs);",1)],
'step-not-halved':[(F,"        if (s != STM_ENOSPC || most / 2u < FS_LISTS_STEP_LEAST) break;","        break;",1)],
'step-asks-nobody':[(F,"    if (s != STM_OK) return 0;\n    fs_reclaim rc = {","    s = STM_OK;\n    fs_reclaim rc = {",1)],
'second-commit-takes-a-step':[(F,"        stm_status cr = fs_sync_commit_only(fs);","        stm_status cr = fs_sync_commit(fs);",1)],
'press-ends-with-the-sweeps':[(F,"    if (stm_sync_pending_freed_by(fs->sync, *by) == 0u && !fs_lists_owe(fs))","    if (stm_sync_pending_freed_by(fs->sync, *by) == 0u)",1)],
'press-forgets-what-a-step-freed':[(F,"    if (fs->lists_steps != steps) *by = fs->lists_step_gen;\n    return STM_OK;","    return STM_OK;",1)],
'press-does-not-count-a-step':[(F,"    *more = swept != 0u || fs->lists_steps != steps;","    *more = swept != 0u;",1)],
'data-asks-only-the-pending':[(F,"    if (stm_sync_pending_free_blocks(fs->sync) == 0 && !fs_lists_owe(fs))","    if (stm_sync_pending_free_blocks(fs->sync) == 0)",1)],
'a-block-back-is-not-counted':[(F,'    if (!cidx || stm_cas_deref_many(cidx, hash, n) != STM_OK)','    if (!cidx || (stm_cas_deref_many(cidx, hash, n) != STM_OK && !cidx))',1)],
'measure-does-not-refuse':[(F,"    s = stm_snapshot_rollback_measure(sidx, snapshot_id, &entries);\n    if (s == STM_OK) {","    s = stm_snapshot_rollback_measure(sidx, snapshot_id, &entries);\n    s = STM_OK;\n    if (s == STM_OK) {",1)],
'a-rollback-frees-no-entry':[(F,"        s = stm_snapshot_rollback_lists(sidx, snapshot_id, &fs_reclaim_ops, &rc);","        s = STM_OK; (void)rc;",1)],
# what the first review found, and its cures
'a-commit-stops-at-a-bad-neighbour':[(G,'            if (load_child(eng, p, j, /*use_cache=*/false, &sib, NULL) != STM_OK)\n                continue;\n','            { stm_status q = load_child(eng, p, j, false, &sib, NULL); if (q != STM_OK) return q; }\n',1)],
'a-collapse-stops-at-a-bad-child':[(G,'        if (load_child(eng, old, 0, /*use_cache=*/false, &c, NULL) != STM_OK)\n            return STM_OK;                      /* as above */\n','        { stm_status q = load_child(eng, old, 0, false, &c, NULL); if (q != STM_OK) return q; }\n',1)],
'a-cut-keeps-a-bad-first-child':[(G,'        if (i == 0) node->children[0] = node->children[1];\n','',1)],
'a-cut-leaves-a-node-without-child':[(G,'        if (node->n_pivots == 0) { *gone = true; return STM_OK; }','        (void)gone; if (node->n_pivots == 0) return STM_OK;',1)],
'a-cut-is-not-written':[(G,'        if (c->n != before) node->dirty = true;\n','        (void)before;\n',1)],
'a-cut-takes-any-error':[(G,'        if (s == STM_ECORRUPT) {\n            c->n++;','        if (s != STM_OK) {\n            c->n++;',1)],
'a-cut-takes-a-root-by-any-error':[(G,'        if (s == STM_ECORRUPT) {\n            c.n      = later','        if (s != STM_OK) {\n            c.n      = later',1)],
'a-cut-goes-past-its-count':[(G,'    while (c->n + c->again < c->most &&\n           i <=','    while (i <=',1)],
'a-cut-is-not-told':[(G,'    eng->was_cut = true;                /* one way or the other */\n','',1)],
'left-out-is-not-kept':[(G,'    const stm_status s = paddr_vec_push(&eng->left_out, paddr, gen);\n    return s == STM_OK ? STM_ECORRUPT : s;','    (void)gen;\n    return STM_ECORRUPT;',1)],
'memory-is-never-counted':[(G,'eng->past && engine_clean_locked(eng) ? eng->root : NULL;','NULL; (void)engine_clean_locked;',1)],
'memory-is-always-counted':[(G,'eng->past && engine_clean_locked(eng) ? eng->root : NULL;','eng->past ? eng->root : NULL; (void)engine_clean_locked;',1)],
'only-a-root-is-counted-from-memory':[(G,'acct_walk(eng, mem ? c->mem : NULL, ','acct_walk(eng, NULL, ',1)],
'left-out-of-every-tree':[(G,'    if (!eng->past) return eng_node_read(eng, paddr, gen, csum, out);\n','',1)],
'a-left-out-root-has-no-leaf':[(G,'        if (depth == 0) w->leaves = w->height = 1u;\n','',1)],
'a-put-stops-at-damage':[(T,'    while ((s = dt_put(t, e, k, klen)) != STM_OK) {\n        s = dt_mend(t, k, klen, k, klen, s);\n        if (s != STM_OK) return s;\n    }\n','    s = dt_put(t, e, k, klen);\n    if (s != STM_OK) return s;\n',1)],
'a-failed-flush-is-not-told':[(T,'        t->lost = true;\n','',1)],
'an-abort-forgets-a-failed-flush':[(T,'    const bool lost = wrote || t->nodes || t->lost;','    const bool lost = wrote || t->nodes;',1)],
'a-reading-goes-on-with-what-it-lost':[(T,'        r.n   = had;\n','        (void)had;\n',1)],
'a-delete-hides-that-it-got-on':[(N,'    return went ? STM_OK : first;','    (void)went; return first;',1)],
'a-delete-hides-that-it-stands':[(N,'    return went ? STM_OK : first;','    return went ? STM_OK : STM_OK;',1)],
'a-moved-place-is-no-progress':[(N,'        if (freed != had || idx->slots[i].at_kind != kind ||\n            idx->slots[i].at_died != died)','        (void)kind; (void)died;\n        if (freed != had)',1)],
'more-derefs-than-there-are':[(K,'    if (idx->records[i].refcount < n) {','    if (idx->records[i].refcount < n) n = idx->records[i].refcount;\n    if (idx->records[i].refcount < n) {',1)],
'a-copy-has-no-entry':[(Y,'        c.puts = sync_sat_add(sync_sat_mul(g->data_drops, z->copies),\n                              g->tree_drops);','        c.puts = sync_sat_add(sync_sat_mul(g->data_drops, 1u), g->tree_drops);',1)],
'one-copy-on-any-pool':[(Y,'    out->copies = slots < STM_EXTENT_MAX_REPLICAS ? slots : STM_EXTENT_MAX_REPLICAS;','    out->copies = slots != 0u ? 1u : 0u;',1)],
'each-node-drops-two':[(F,'    return fs_sat_mul(nodes, 3u);','    return fs_sat_mul(nodes, 2u);',1)],
'a-reclaim-forgets-the-last-step':[(F,'        (stepped && (stm_sync_pending_freed_by(fs->sync, by) != 0u ||\n                     fs_lists_owe(fs))))','        (stepped && fs_lists_owe(fs)))',1)],
'a-reclaim-waits-for-older-blocks':[(F,'    if (stepped) by = fs->lists_step_gen;\n','',1)],
# what the second review found, and its cures
'one-reading-condemns-a-node':[(G,'reading < 2;','reading < 1;',1)],
'a-node-has-three-readings':[(G,'reading < 2;','reading < 3;',1)],
'the-store-is-not-asked':[(G,'        if (eng->vt->ask_again && !eng->vt->ask_again(eng->vt_ctx, paddr, r)) return r;\n','',1)],
'the-store-is-asked-at-first-only':[(G,'        if (eng->vt->ask_again && !eng->vt->ask_again(eng->vt_ctx, paddr, r)) return r;\n','        if (reading == 0 && eng->vt->ask_again && !eng->vt->ask_again(eng->vt_ctx, paddr, r)) return r;\n',1)],
'the-store-is-asked-at-last-only':[(G,'        if (eng->vt->ask_again && !eng->vt->ask_again(eng->vt_ctx, paddr, r)) return r;\n','        if (reading == 1 && eng->vt->ask_again && !eng->vt->ask_again(eng->vt_ctx, paddr, r)) return r;\n',1)],
'an-outage-is-noted':[(G,'        if (eng->vt->ask_again && !eng->vt->ask_again(eng->vt_ctx, paddr, r)) return r;\n','        if (eng->vt->ask_again && !eng->vt->ask_again(eng->vt_ctx, paddr, r)) break;\n',1)],
'the-store-keeps-what-is-cached':[(E,'    stm_bdev_drop_cached(ctx->bdev);\n','',1)],
'any-device-reads-a-label':[(E,'return why != STM_EIO || stm_bdev_reads_a_label(ctx->bdev);','(void)why; return true;',1)],
'one-label-stands-for-all':[(L,'for (uint32_t l = 0; l < STM_LABELS_PER_DEVICE; l++) {\n        uint64_t off = 0;\n        if (stm_ub_slot_offset(lo[l], STM_UB_MIRROR_SLOT','for (uint32_t l = 0; l < 1u; l++) {\n        uint64_t off = 0;\n        if (stm_ub_slot_offset(lo[l], STM_UB_MIRROR_SLOT',1)],
'a-bad-sector-is-no-damage':[(G,'    return s == STM_ECORRUPT || s == STM_EBADTAG || s == STM_EIO;','    return s == STM_ECORRUPT || s == STM_EBADTAG;',1)],
'any-error-is-damage':[(G,'    return s == STM_ECORRUPT || s == STM_EBADTAG || s == STM_EIO;','    return s != STM_OK;',1)],
'a-noted-node-is-read-again':[(G,'    if (is_left_out(eng, paddr)) return STM_ECORRUPT;\n','',1)],
'the-first-error-is-told':[(G,'    return s == STM_OK ? STM_ECORRUPT : s;\n}','    return s == STM_OK ? STM_EIO : s;\n}',1)],
'a-walk-ends-at-the-first':[(G,'        if (s == STM_ECORRUPT && eng->past) { bad = true; s = STM_OK; }\n','        (void)bad;\n',1)],
'a-walk-tells-of-no-damage':[(G,'    return s == STM_OK && bad ? STM_ECORRUPT : s;','    (void)bad; return s;',1)],
'the-known-cut-reads-every-leaf':[(G,'        if (c->known && node->children[i].is_leaf &&\n            !is_left_out(eng, node->children[i].paddr)) { i++; continue; }\n','',1)],
'the-known-cut-keeps-the-notes':[(G,'        left_out_drop(eng, 0u, eng->left_ripe);\n    }\n','    }\n',1)],
'the-known-cut-drops-notes-too-soon':[(G,'!c.passed && c.n + c.again < c.most &&','!c.passed &&',1)],
'notes-dropped-and-not-counted-anew':[(G,'        eng->was_cut = true;\n        left_out_drop(','        left_out_drop(',1)],
'a-step-does-not-mend':[(N,'    if (most != 0u)\n        first = stm_dead_tree_mend(','    if (most == UINT64_MAX)\n        first = stm_dead_tree_mend(',1)],
'a-mend-counts-nothing':[(T,'    t->damaged += cut;\n    t->again   += *again;\n','    t->again   += *again;\n',1)],
'damage-is-not-owed':[(N,'                   atomic_load_explicit(&idx->broken, memory_order_relaxed));','                   (atomic_load_explicit(&idx->broken, memory_order_relaxed) && false));',1)],
'damage-is-in-no-measure':[(N,'    n += stm_dead_tree_broken(&idx->dead);\n','',1)],
'a-nonsense-value-stays':[(T,'        /* Nothing that was written: the new one takes its place. */\n','        free(was); return STM_ECORRUPT;\n',1)],
'nonsense-over-is-not-counted':[(T,'        t->damaged++;\n        found = false;','        found = false;',1)],
'an-entry-struck-out-is-not-counted':[(T,'    t->damaged++;\n    dt_forget_bad(t, k, klen);\n    return STM_OK;\n','    dt_forget_bad(t, k, klen);\n    return STM_OK;\n',1)],
'a-struck-entry-stays-noted':[(T,'    t->damaged++;\n    dt_forget_bad(t, k, klen);\n    return STM_OK;\n','    t->damaged++;\n    return STM_OK;\n',1)],
'a-strike-that-finds-nothing-is-fine':[(T,'    if (!found) return STM_ECORRUPT;\n    t->damaged++;','    if (!found) return STM_OK;\n    t->damaged++;',1)],
'a-new-entry-stays-noted':[(T,'    dt_forget_bad(t, k, klen);\n    if (e->kind == STM_DEAD_NODE)','    if (e->kind == STM_DEAD_NODE)',1)],
'an-entry-out-of-reach-stays-noted':[(T,'        if (s == STM_ECORRUPT) dt_forget_bad(t, t->bad[last].key, t->bad[last].len);\n        else if (s != STM_OK)  return s;','        if (s != STM_OK && s != STM_ECORRUPT) return s;',1)],
'an-entry-out-of-reach-ends-a-mend':[(T,'        else if (s != STM_OK)  return s;\n','        if (s != STM_OK)  return s;\n',1)],
'a-bad-entry-is-owed-by-nobody':[(T,'    return t->n_bad != 0u || stm_btree_engine_left_out(t->eng, &since) + since != 0u;','    return stm_btree_engine_left_out(t->eng, &since) + since != 0u;',1)],
'a-bad-entry-is-noted-twice':[(T,'        if (t->bad[i].len == klen && memcmp(t->bad[i].key, k, klen) == 0)\n            return STM_OK;','        if (t->bad[i].len == klen && memcmp(t->bad[i].key, k, klen) == 0)\n            (void)0;',1)],
'more-bad-entries-than-room-end-a-look':[(T,'sizeof t->bad[0]) return STM_OK;','sizeof t->bad[0]) return STM_ENOMEM;',1)],
'strikes-go-past-the-count':[(T,'    for (; t->n_bad != 0u && *spent < most; ++*spent) {','    for (; t->n_bad != 0u; ++*spent) {',1)],
'a-mend-with-no-count-left-goes-on':[(T,'    if (t->grown || *spent == most || !stm_dead_tree_mends(t)) return STM_OK;','    if (t->grown || !stm_dead_tree_mends(t)) return STM_OK;',1)],
'a-bad-entry-ends-a-look':[(T,'        if (r->passed) {\n            r->err = dt_note_bad(r->t, k, klen);\n            if (r->err != STM_OK) return 1;\n            ++*r->passed;\n            return 0;\n        }\n','        (void)dt_note_bad;\n',1)],
'a-bad-entry-is-not-noted':[(T,'            r->err = dt_note_bad(r->t, k, klen);\n            if (r->err != STM_OK) return 1;\n            ++*r->passed;\n            return 0;\n','            (void)dt_note_bad; ++*r->passed;\n            return 0;\n',1)],
'a-look-is-not-told-of-a-bad-entry':[(T,'            r->err = dt_note_bad(r->t, k, klen);\n            if (r->err != STM_OK) return 1;\n            ++*r->passed;\n            return 0;\n','            r->err = dt_note_bad(r->t, k, klen);\n            if (r->err != STM_OK) return 1;\n            return 0;\n',1)],
'a-bad-entry-ends-a-delete':[(T,'            s = damage != STM_DEAD_STOP && r.bad ? dt_strike(t, r.bad, r.bad_len)\n                                                 : r.err;','            (void)dt_strike; s = r.err;',1)],
'a-step-that-failed-is-not-counted':[(N,'    if (!went && first != STM_OK)\n','    if (!went && first != STM_OK && first == STM_EINVAL)\n',1)],
'every-error-of-a-step-is-counted':[(N,'    if (!went && first != STM_OK)\n','    if (first != STM_OK)\n',1)],
'a-round-commits-once':[(F,'        if (*swept != 0u && (!fs_lists_owe(fs) || fs->lists_steps != steps)) break;','        (void)steps; if (*swept != 0u) break;',1)],
'what-is-owed-is-always-due':[(F,'    if ((swept != 0u && stm_sync_pending_freed_by(fs->sync, by) != 0u) ||\n        (stepped && (stm_sync_pending_freed_by(fs->sync, by) != 0u ||\n                     fs_lists_owe(fs))))','    if ((swept != 0u || stepped) &&\n        (stm_sync_pending_freed_by(fs->sync, by) != 0u || fs_lists_owe(fs)))',1)],
'a-failed-step-went-on':[(F,'    if (s == STM_OK) {\n        fs->lists_steps++;','    if (s != STM_EINVAL) {\n        fs->lists_steps++;',1)],
# review 4: a cut waits for a commit and a look
'a-mount-sweeps-past-a-bad-node':[(N,'    if (s == STM_OK && (passed != 0u || walked != STM_OK)) s','    if (s == STM_OK && passed != 0u) s',1)],
'a-mount-sweeps-past-a-bad-entry':[(N,'    if (s == STM_OK && (passed != 0u || walked != STM_OK)) s','    if (s == STM_OK && walked != STM_OK) s',1)],
'a-bad-node-ends-a-mounts-reading':[(N,'    stm_status s = walked == STM_ECORRUPT ? STM_OK : walked;','    stm_status s = walked;',1)],
'a-drop-tells-nobody-of-what-reads':[(T,'    t->damaged += cut;\n    t->again   += again;\n','    t->damaged += cut;\n',1)],
'a-mend-tells-nobody-of-what-reads':[(T,'    t->again   += *again;\n','',1)],
'what-reads-again-costs-no-count':[(G,'    while (c->n + c->again < c->most &&','    while (c->n < c->most &&',1)],
'the-known-cut-drops-young-notes':[(G,'        left_out_drop(eng, 0u, eng->left_ripe);\n    }\n','        left_out_drop(eng, 0u, eng->left_out.n);\n    }\n',1)],
'strikes-cost-nothing':[(T,'*spent < most; ++*spent) {','*spent < most; ) {',1)],
'a-note-hides-its-node-from-a-look':[(G,'    if (paddr != eng->looks && is_left_out(','    if (is_left_out(',1)],
'a-look-never-ends':[(G,'    eng->looks = 0;\n','',1)],
'a-young-note-is-ripe':[(G,'    *later = c->known && left_out_at(eng, paddr) >= eng->left_ripe;','    *later = false;',1)],
'a-drop-waits-for-its-turn':[(G,'    *later = c->known && left_out_at(eng, paddr) >= eng->left_ripe;','    *later = left_out_at(eng, paddr) >= eng->left_ripe;',1)],
'no-commit-makes-a-note-ripe':[(G,'    if (!eng->unproven) eng->left_ripe = eng->left_out.n;\n','',1)],
'an-idle-commit-makes-no-note-ripe':[(G,'    if (p->idle) {\n        acct_left_out(eng);\n','    if (p->idle) {\n',1)],
'a-note-stays-when-its-node-reads':[(G,'    left_out_drop(eng, left_out_at(eng, paddr), 1u);\n','    if (s != STM_OK) left_out_drop(eng, left_out_at(eng, paddr), 1u);\n',1)],
'what-reads-again-is-not-told':[(G,'    if (s == STM_OK) c->again++;\n','',1)],
'notes-ripen-when-one-goes':[(G,'    if (i < eng->left_ripe)\n        eng->left_ripe -= n < eng->left_ripe - i ? n : eng->left_ripe - i;\n','',1)],
'a-look-that-fails-drops-the-note':[(G,'    if (s != STM_OK && s != STM_ECORRUPT) return s;\n    left_out_drop','    left_out_drop',1)],
'a-root-goes-before-its-turn':[(G,'            c.n      = later ? 0u : 1u;\n            c.passed = later;\n            gone     = !later;','            c.n      = 1u;\n            c.passed = later;\n            gone     = true;',1)],
'a-step-cuts-at-once':[(N,'                                          STM_DEAD_STRIKE, NULL, batch,','                                          STM_DEAD_CUT, NULL, batch,',1)],
'a-step-does-not-look-ahead':[(T,'        r.ahead = damage == STM_DEAD_STRIKE ? DT_AHEAD : 0u;','        r.ahead = damage == STM_DEAD_STRIKE ? 0u * DT_AHEAD : 0u;',1)],
'a-step-looks-ahead-without-end':[(T,'    if (r->met) return --r->ahead == 0u;','    if (r->met) return 0;',1)],
'a-met-node-is-no-damage':[(T,'        if (s == STM_OK && r.met) s = STM_ECORRUPT;\n','',1)],
'what-was-met-is-met-for-good':[(T,'        r.met = false;\n','',1)],
'what-reads-again-does-not-end-a-step':[(N,'    if (idx->dead.grown) left = 0;\n','',1)],
'a-device-that-comes-and-goes-counts-for-good':[(N,'        if (idx->looked && first == STM_OK && spent == again) first = STM_EAGAIN;\n','',1)],
'one-look-is-one-too-many':[(N,'        if (idx->looked && first == STM_OK','        if (first == STM_OK',1)],
'a-look-is-held-against-a-step-that-went':[(N,'    if (went) idx->looked = false;\n','',1)],
'a-look-beside-a-cut-is-nothing':[(N,'first == STM_OK && spent == again) first','first == STM_OK) first',1)],
'an-epoch-that-did-not-read-refuses-ops':[(F,'    pthread_mutex_unlock(&fs->admit_mu);\n    return unread;','    pthread_mutex_unlock(&fs->admit_mu);\n    return unread && false;',1)],
'an-op-alone-does-not-read-the-epoch-again':[(F,'    fs_press_lock(fs);\n    fs_admit_reread(fs);\n    if (fs_admit_epoch(fs) != epoch) {','    fs_press_lock(fs);\n    if (fs_admit_epoch(fs) != epoch) {',1)],
'a-rollback-does-not-read-the-epoch-again':[(F,'    if (first) {\n        fs_admit_reread(fs);\n','    if (first) {\n',1)],
'an-orphan-does-not-read-the-epoch-again':[(F,'    fs_press_lock(fs);\n    fs_admit_reread(fs);\n    bool fresh','    fs_press_lock(fs);\n    bool fresh',1)],
# review 5: a commit that wrote, one epoch, a stock of notes, a node passed over, the migrate
'a-commit-that-wrote-nothing-is-proof':[(Y,' &&\n        !stm_snapshot_index_wants_commit(s->snap_idx)) {',') {',1)],
'a-quiet-pool-writes-for-ever':[(N,'    const bool wants = stm_dead_tree_wants_commit(&idx->dead);','    const bool wants = true;',1)],
'what-is-ripe-wants-a-commit-too':[(T,'    (void)stm_btree_engine_left_out(t->eng, &since);\n    return since != 0u;','    return stm_btree_engine_left_out(t->eng, &since) + since != 0u;',1)],
'a-step-ends-only-where-it-found':[(N,'    if (idx->dead.grown) left = 0;','    if (again != 0u) left = 0;',1)],
'a-drop-does-not-say-that-it-grew':[(T,'    if (again != 0u) t->grown = true;\n','',1)],
'a-mend-does-not-say-that-it-grew':[(T,'    if (*again != 0u) t->grown = true;\n','',1)],
'grown-for-ever':[(T,'    t->grown = false;\n    if (!t->open) return STM_OK;','    if (!t->open) return STM_OK;',1)],
'each-look-at-a-stock-is-the-last':[(N,'        if (!stm_dead_tree_mends(&idx->dead)) idx->looked = true;','        idx->looked = true;',1)],
'an-old-affair-is-held-against-a-delete':[(N,'STM_DEAD_NODE, idx->slots[s].e.extent_txg);\n        idx->looked = false;\n','STM_DEAD_NODE, idx->slots[s].e.extent_txg);\n',1)],
'a-leaf-under-one-passed-over-is-forgotten':[(G,'            if (!node->children[i].is_leaf) c->passed = true;\n','',1)],
# review 6: every look asked, the device of the lists, no way down under a node nobody counted
'only-the-last-look-is-told':[(N,'        if (idx->looked && first == STM_OK && spent == again) first = STM_EAGAIN;','        if (idx->looked && !stm_dead_tree_mends(&idx->dead) && first == STM_OK && spent == again) first = STM_EAGAIN;',1)],
'a-quorum-without-device-0-is-proof':[(Y,'sync_images_finalize(s, s->primary_took);','sync_images_finalize(s, true);',1)],
'device-0-never-took-one':[(Y,'            if (i == primary) s->primary_took = true;\n        } else if (sw == STM_EROFS) {','        } else if (sw == STM_EROFS) {',1)],
'device-0-took-one-is-true-for-ever':[(Y,'    bool primary_short = false;\n    s->primary_took = false;\n    (void)stm_alloc_get_device_id(s->alloc, &primary);\n\n    /* Asked','    bool primary_short = false;\n    (void)stm_alloc_get_device_id(s->alloc, &primary);\n\n    /* Asked',1)],
'a-roster-change-is-no-proof':[(Y,'            in_new++;\n            if (i == primary) s->primary_took = true;\n','            in_new++;\n',1)],
'unproven-for-ever':[(G,'    eng->unproven = false;\n','',1)],
'a-look-goes-on-down':[(G,'        if (later || (c->known && found && s == STM_OK)) {','        if (later) {',1)],
'a-look-at-the-root-goes-on-down':[(G,'        } else if (s == STM_OK && found && c.known) {','        } else if (false && s == STM_OK && found && c.known) {',1)],
'a-look-at-the-root-forgets-what-is-under-it':[(G,'found && c.known) {\n            c.passed = true;\n','found && c.known) {\n',1)],
'a-drop-goes-no-further-either':[(G,'        if (later || (c->known && found && s == STM_OK)) {','        if (later || (found && s == STM_OK)) {',1)],
'an-epoch-looks-twice':[(T,'    if (t->grown || *spent == most || !stm_dead_tree_mends(t)) return STM_OK;','    if (*spent == most || !stm_dead_tree_mends(t)) return STM_OK;',1)],
'what-is-under-a-root-passed-over-is-forgotten':[(G,'            c.passed = later;\n','',1)],
'a-migrate-does-not-read-the-epoch-again':[(F,'                fs_admit_reread(fs);\n                s = fs->admit_err;','                s = fs->admit_err;',1)],
'a-migrate-takes-an-unread-epoch-for-an-answer':[(F,'    if (s != STM_OK && fs_admit_goes_on(fs, s)) {\n        /* What was refused','    if (s == STM_ENOSPC) {\n        /* What was refused',1)],
'a-migrate-commits-for-an-unread-epoch':[(F,'        if (g.unread) {\n            /* The epoch','        if (false && g.unread) {\n            /* The epoch',1)],
}
# faults no test can see, with the reason
NONE={}
OWN={'stats-take-the-lock':(('test_fs_windows','fs_stats_wait_for_no_io_of_a_commit'),),
     'one-copy-on-any-pool':(('test_sync_multi','sync_multi_a_drop_lists_an_entry_a_copy'),),
     'a-quorum-without-device-0-is-proof':(('test_sync_multi','sync_multi_a_commit_device_0_did_not_take_proves_nothing_of_the_lists'),),
     'device-0-never-took-one':(('test_sync_multi','sync_multi_a_commit_device_0_did_not_take_proves_nothing_of_the_lists'),),
     'device-0-took-one-is-true-for-ever':(('test_sync_multi','sync_multi_a_commit_device_0_did_not_take_proves_nothing_of_the_lists'),),
     'a-roster-change-is-no-proof':(('test_sync_multi','sync_multi_a_commit_device_0_did_not_take_proves_nothing_of_the_lists'),),
     'unproven-for-ever':(('test_sync_multi','sync_multi_a_commit_device_0_did_not_take_proves_nothing_of_the_lists'),)}
FILES=(T,N,F,Y,D,G,K,E,L)
def plant(ed):
    s={f:open(f'{I}/{f}').read() for f in FILES}
    for f,a,b,c in ed:
        assert s[f].count(a)==c,(f,s[f].count(a),a); s[f]=s[f].replace(a,b)
    return s
if sys.argv[1:]==['check']:
    bad=0
    for n,ed in M.items():
        try: plant(ed)
        except AssertionError as e: bad+=1; print('NO ANCHOR',n,str(e)[:160])
    print(len(M)-1,'faults,',bad,'without their anchor'); sys.exit(bad!=0)
W=os.path.abspath(sys.argv[1]); only=sys.argv[2:]
SUITES=(('test_snapshot',''),('test_btree_engine',''),('test_cas_index',''),('test_fs_snapshot_steps',''),('test_fs_snapshot_lists',''),('test_fs_snapshot_capacity',''),('test_fs_reserve',''),('test_fs_admission',''),('test_fs_admission_wall',''),('test_fs',''),('test_sync',''))
def sh(c,**k): return subprocess.run(c,shell=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,**k)
os.makedirs(W,exist_ok=True)
r=sh(f"rsync -rlc --delete --exclude .git --exclude /b --exclude /tests/tharness.h {I}/ {W}/"); assert r.returncode==0,r.stdout
t=open(I+'/tests/tharness.h').read(); a='        stm_test_register(&stm_test_entry_##name_);'; assert t.count(a)==1
t=t.replace(a,'        if (!getenv("ONLYT") || strstr(#name_, getenv("ONLYT")))'+' '*8+'\\\n'+a)
t='#include <stdlib.h>\n#include <string.h>\n'+t
h=W+'/tests/tharness.h'
if not os.path.exists(h) or open(h).read()!=t: open(h,'w').write(t)
r=sh('cmake -S . -B b -DCMAKE_BUILD_TYPE=Release -DSTM_ENABLE_PQ=OFF',cwd=W); assert r.returncode==0,r.stdout[-400:]
bad=0
for n,ed in M.items():
    if only and n not in only: continue
    for f,s in plant(ed).items():
        p=f'{W}/{f}'
        if open(p).read()!=s: open(p,'w').write(s)
    t0=time.time(); r=sh('cmake --build b -j4 --target '+' '.join(x for x,_ in OWN.get(n,SUITES)),cwd=W)
    if r.returncode: print(n,'DOES NOT BUILD',[l for l in r.stdout.split('\n') if ' error: ' in l or '***' in l][:1],flush=True); bad+=1; continue
    t1=time.time(); by=None; fails=[]
    for x,o in OWN.get(n,SUITES):
        env=dict(os.environ); env.pop('ONLYT',None)
        if o: env['ONLYT']=o
        try:
            r=sh(f'./b/tests/{x}',cwd=W,env=env,timeout=1500)
            if r.returncode:
                by=x; out=r.stdout.split('\n')
                fails=[l.split()[1] for l in out if l.startswith('FAIL ')] or [l[:110] for l in out if 'broken' in l or 'TESTING' in l or 'available' in l][-1:]
                break
        except subprocess.TimeoutExpired: by=x+' (time)'; break
    ok=bool(by) if ed else not by; bad+=not ok
    if by and not ed: print('\n'.join(r.stdout.split('\n')[-120:]),flush=True)
    print(f"{'ok ' if ok else '???'} {n}: {by} {fails[:4]} (build {t1-t0:.0f} s, run {time.time()-t1:.0f} s)",flush=True)
print('done,',bad,'to look at')
