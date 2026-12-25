#!/usr/bin/env python3
"""Planted faults of the free-space check in single nodes (img 12), in a private
copy. pmut.py WORKDIR [NAME...]; pmut.py check: the anchors only.
Suites run shortest first and stop at the first that sees the fault."""
import os,subprocess,sys,time
I=os.environ['TREE']
B='src/bootstrap/pool.c'; T='src/tree_image/tree_image.c'; E='src/btree_engine/engine.c'; Y='src/sync/sync.c'; F='src/fs/fs.c'; A='src/alloc/alloc.c'
M={
'unchanged':[],
# the pool's count, floor and credit
'take-is-not-counted':[(B,"    if (a->avail_live) a->avail_nodes -= nnodes;\n    atomic_store","    atomic_store",1)],
'freed-anew-stays-counted':[(B,"            if (a->avail_live && e->free_gen < a->reuse_below_gen)\n                a->avail_nodes -= nnodes;\n            if (free_gen","            if (free_gen",1)],
'taken-back-stays-counted':[(B,"        if (a->avail_live && e->free_gen < a->reuse_below_gen)\n            a->avail_nodes -= nnodes;\n        *at","        *at",1)],
'no-floor':[(B,"    if (a && a->defer_armed) a->floor_nodes = nodes;","    (void)nodes; if (a && a->defer_armed) a->floor_nodes = 0;",1)],
'floor-off-by-one':[(B,"a->avail_nodes - nnodes < a->floor_nodes","a->avail_nodes - nnodes + 1u < a->floor_nodes",1)],
'floor-outlives-its-commit':[(B,"    a->avail_live  = false;\n    a->floor_nodes = 0;","    a->avail_live  = false;",1),(B,"    a->avail_live  = true;\n    a->floor_nodes = 0;","    a->avail_live  = true;",1)],
'pending-not-marked':[(B,"    pending_mark(a, first_node, nnodes);\n    return STM_OK;","    (void)pending_mark;\n    return STM_OK;",1)],
'taken-back-stays-marked':[(B,"        pending_unmark(a, first, nnodes);\n        free(e);\n        return;","        free(e);\n        return;",1)],
'credit-counts-the-pending':[(B,"!bit_is_set(a->bitmap, node) || bit_is_set(a->pending_map, node) ||","!bit_is_set(a->bitmap, node) ||",1)],
'credit-counts-twice':[(B,"        bit_set(gain, node);\n","",1)],
'gain-of-any-generation':[(B,"        if (e->free_gen != free_gen) continue;\n        uint64_t first = 0;","        (void)free_gen;\n        uint64_t first = 0;",1)],
'gain-counts-twice':[(B,"        bit_clear(at, node);        /* a second mention counts nothing */\n","",1)],
# the engine's price of inserts at the tail, the image's of a claim
'tail-cut-half-as-often':[(E,"held / (ENG_LEAF_TAIL_FILL - c->tail_bytes + 1u)","held / (2u * ENG_LEAF_TAIL_FILL)",1)],
'tail-forgets-the-leaf-there-was':[(E,"sat_add(d->fresh ? 0u : ENG_PAYLOAD_CAP,","sat_add(0u,",1)],
'tail-counted-in-entries':[(E,"        const uint64_t by_tail = held / (ENG_LEAF_TAIL_FILL - c->tail_bytes + 1u);","        (void)held; const uint64_t by_tail = by_count / (ENG_LEAF_TAIL_FILL / c->tail_bytes) + (d->fresh ? 0u : 1u);",1)],
# the cures of audit round 1
'a-merge-may-use-the-reserve':[(F,"    if (moves) fs_mark_growing(fs);\n","",1)],
'due-forgotten':[(Y,"    out->after.snapshots.due = sync_min(g->trees, sync_sat_add(\n                                   z->snapshots.records, g->snapshots));\n","",1)],
'clones-destroy-not-held':[(F,"    if (z->clones != 0u) {","    if (z->clones == UINT64_MAX) {",1)],
'rollbacks-target-an-edit':[(F,"        .snapshots = 1u,    /* shorter, and maybe inline again */\n        .snapshot_edits = newer,","        .snapshot_edits = fs_sat_add(newer, 1u),",1)],
'new-clone-not-counted':[(Y,"    out->after.clones  = sync_sat_add(z->clones, g->clones);\n","",1)],
'new-key-not-counted':[(Y,"        z->most_keys != 0u ? z->most_keys : sync_min(g->datasets, 1u),\n        g->keys > g->datasets ? g->keys - g->datasets : 0u);","        z->most_keys, 0u);",1)],
'a-key-of-each':[('src/keyschema/keyschema.c',"            ? run + 1u : 1u;","            ? 1u : 1u;",1)],
'kept-for-the-fresh-alone':[(Y,"s->fin_begun == target_gen)","is_fresh && s->fin_begun == target_gen)",1)],
'kept-though-not-durable':[(T,"(durable || im->kept)","(durable || !durable)",1)],
'an-unasked-retry-drops-it':[(T,"(durable || im->kept)","durable",1)],
'kept-past-its-landing':[(T,"    im->open       = false;\n    im->kept       = false;\n","    im->open       = false;\n",1)],
'a-flush-uses-the-kept-up':[(T,"    if (im->kept) {\n","    if (im->kept) {\n        im->kept = false;\n",1)],
'a-faulted-devices-tree-stays-open':[(Y,"        if (faulted) {\n            stm_alloc_abort(ai);\n","        if (faulted) {\n",1)],
'a-root-of-nothing':[(Y,"    return out->paddr != 0 && bp->bp_kind == kind ? ","    return bp->bp_kind == kind ? ",1)],
'a-node-of-any-generation':[('src/btree_engine/btnode_io.c',"(info.gen != gen ||\n","(false ||\n",2)],
'spill-of-more-records-than-there-are':[(T,"    return sat_mul(keys < most ? keys : most, z->rec_spill);","    (void)most; return sat_mul(keys, z->rec_spill);",1)],
'edits-cost-nothing':[(T,"        .dels      = c->edits,","        .dels      = 0u,",1),(T,"spill_of(z, c, sat_add(puts, c->edits)),","spill_of(z, c, puts),",1)],
'adds-take-no-bytes':[(T,"        .put_bytes = sat_mul(puts, z->rec_bytes),","        .put_bytes = 0u,",1)],
'all-is-what-is-due':[(T,"sat_add(z->all ? z->records : z->due, c->adds)","sat_add(z->due, c->adds)",1)],
'after-forgets-the-inner-nodes':[(T,"    const uint64_t more = sat_add(after.debt.leaves - z->debt.leaves,\n                                  after.debt.internal - z->debt.internal);","    const uint64_t more = after.debt.leaves - z->debt.leaves;",1)],
# the table of what a claim costs each store
'roots-free':[(Y,"        .edits = sync_min(z->devices, z->roots.records),","        .edits = 0u,",1)],
'dataset-made-free':[(Y,"        .adds = g->datasets, .edits","        .adds = 0u, .edits",1)],
'dataset-roots-free':[(Y,".edits = sync_sat_add(g->trees, g->dataset_edits),",".edits = g->dataset_edits,",1)],
'dataset-edits-free':[(Y,".edits = sync_sat_add(g->trees, g->dataset_edits),",".edits = g->trees,",1)],
'lists-free':[(Y,"        .adds  = sync_sat_add(sync_min(g->trees, z->snapshots.records),\n                              g->snapshots),","        .adds  = g->snapshots,",1)],
'snapshots-free':[(Y,"        .adds  = sync_sat_add(sync_min(g->trees, z->snapshots.records),\n                              g->snapshots),","        .adds  = sync_min(g->trees, z->snapshots.records),",1)],
'snapshot-edits-free':[(Y,"        .edits = g->snapshot_edits,","        .edits = 0u,",1)],
'chunks-free':[(Y,"        .adds  = g->chunks,","        .adds  = 0u,",1)],
'chunk-drops-free':[(Y,"sync_sat_add(sync_min(g->data_drops, chunks), z->unref),","((void)chunks, z->unref),",1)],
'unreferenced-free':[(Y,"sync_sat_add(sync_min(g->data_drops, chunks), z->unref),","sync_min(g->data_drops, chunks),",1)],
'pieces-free':[(Y,"        .adds  = g->data_pieces,","        .adds  = 0u,",1)],
'drops-free':[(Y,"        .adds  = g->data_pieces,\n        .edits = sync_sat_add(g->data_drops, z->unref),","        .adds  = g->data_pieces,\n        .edits = z->unref,",1)],
'unref-free':[(Y,"        .adds  = g->data_pieces,\n        .edits = sync_sat_add(g->data_drops, z->unref),","        .adds  = g->data_pieces,\n        .edits = g->data_drops,",1)],
# the sweep's room
'sweep-asks-for-no-room':[(A,"    if (a->pending_count == 0 || spare == UINT64_MAX) return STM_OK;","    if (a->pending_count + 1u != 0) return STM_OK;",1)],
'sweep-leaves-the-roots-nothing':[(A,".spare = spare > leave ? spare - leave : 0u };",".spare = spare }; (void)leave;",1)],
'sweep-takes-the-floor':[(B,"    return a->avail_nodes > a->floor_nodes ? a->avail_nodes - a->floor_nodes : 0u;","    return a->avail_nodes;",1)],
'sweep-in-a-retry':[(A,"    if (a->image.open) return STM_OK;\n    a->last_swept = 0;\n","    a->last_swept = 0;\n",1)],
'sweep-all-or-nothing':[(A,"                    full = true;\n                    break;\n                }\n                memcpy","                    full = true;\n                }\n                if (!r.all) { full = true; break; }\n                memcpy",1)],
'sweep-one-too-many':[(A,"                if (stm_tree_image_size_bound(&r.size, &r.took) > r.spare) {","                if (stm_tree_image_size_bound(&r.size, &r.took) > r.spare + 1u) {",1)],
'sweep-counts-no-leaf':[(A,"                if (first || !stm_tree_image_one_leaf(&a->image, before, key_buf))\n                    r.took.leaves++;","                if (first) r.took.leaves++;",1)],
'sweep-counts-each-a-leaf':[(A,"                if (first || !stm_tree_image_one_leaf(&a->image, before, key_buf))\n                    r.took.leaves++;","                (void)first;\n                    r.took.leaves++;",1)],
'sweep-begins-at-the-bottom':[(A,"                    a->sweep_from = e->start_block;\n","                    a->sweep_from = 0;\n",1)],
'sweep-goes-no-second-lap':[(A,"lap < (from != 0u ? 2u : 1u) && !full","lap < 1u && !full",1)],
'sweep-unsorted':[(A,"    if (!r.all) a->pending_head = pending_sorted(a->pending_head);\n","    if (r.all) a->pending_head = pending_sorted(a->pending_head);\n",1)],
'sweep-never-sorts':[(A,"    if (!r.all) a->pending_head = pending_sorted(a->pending_head);\n","    (void)pending_sorted;\n",1)],
'sort-loses-a-run':[(A,"    for (unsigned i = 0; i < 64u; i++) list = pending_merge(run[i], list);","    for (unsigned i = 1; i < 64u; i++) list = pending_merge(run[i], list);",1)],
'swept-blocks-count-entries':[(A,"            a->swept_blocks   += e->length_blocks;\n","            a->swept_blocks++;\n",1)],
'one-leaf-always':[(T,"&n) == STM_OK && n == 1u;","&n) == STM_OK;",1)],
'claim-forgets-the-due':[(T,"        .reach     = c->leaves != 0u ? sat_add(puts, c->leaves) : 0u,","        .reach     = c->leaves,",1)],
'reclaim-one-commit':[(F,"    for (unsigned k = 0; k < 2u; k++) {\n        if (fs_sync_commit(fs) != STM_OK) return true;","    for (unsigned k = 0; k < 1u; k++) {\n        if (fs_sync_commit(fs) != STM_OK) return true;",1)],
'reclaim-one-round':[(F,"    if (swept != 0u && stm_sync_pending_freed_by(fs->sync, by) != 0u) *due = by;\n","",1)],
'press-one-round':[(F,"    *more = swept != 0u;\n","    *more = false;\n",1)],
'reclaim-until-all-is-swept':[(F,"        if (*swept != 0u) break;\n","        if (stm_sync_pending_free_blocks(fs->sync) != 0u && k == 1u) k = 0;\n",1)],
'keys-free':[(Y,"{ .adds = g->keys,","{ .adds = 0u,",1)],
'key-edits-free':[(Y,"                                             .edits = g->key_edits };","                                             .edits = 0u };",1)],
'log-has-what-it-will':[(Y,"sync_sat_add(most - has, most));","((void)has, most));",1)],
'log-free':[(Y,"    out->writes = sync_sat_add(out->writes, sync_sat_add(most - has, most));","    (void)most; (void)has;",1)],
# the check
'fits-forgets-the-stores':[(F,"    if (fs_sat_add(t->nodes, p.writes) > fs->admit_avail) return false;","    if (t->nodes > fs->admit_avail) return false;",1)],
'fits-forgets-the-growth':[(F,"fs_sat_add(fs_sat_add(t->nodes, p.grows),","fs_sat_add(t->nodes,",1)],
'fits-forgets-the-reserve':[(F,"                                     fs_admit_reserve(fs, &p.after));\n    return left","                                     0u);\n    return left",1)],
'reserve-of-the-stores-now':[(F,"                                     fs_admit_reserve(fs, &p.after));\n    return left","                                     fs_admit_reserve(fs, &fs->admit_stores));\n    return left",1)],
'credit-not-taken':[(F,"    return left <= fs_sat_add(fs->admit_avail, fs->admit_freed);","    return left <= fs->admit_avail;",1)],
'only-room-is-held-to-the-reserve':[(F,"    if (!growing) return true;\n    const uint64_t left","    (void)growing;\n    const uint64_t left",1)],
'reserve-forgets-the-stores':[(F,"    worst = fs_sat_add(worst, fs_delete_stores_price(z));\n","",1)],
'reserve-forgets-a-snapshot':[(F,"        if (p.writes > worst) worst = p.writes;\n    }\n    return worst;","    }\n    return worst;",1)],
'pieces-not-claimed':[(F,"                                  fs_admit_frag_eff(fs, fs->admit_frag));\n    out->data_drops","                                  0u);\n    out->data_drops",1)],
'drops-not-claimed':[(F,"    out->data_drops  = fs_sat_add(out->data_drops, fs->admit_xdrops);\n","",1)],
'trees-not-claimed':[(F,"    out->trees       = fs_sat_add(out->trees, t->trees);\n","    (void)t;\n",1)],
'floor-asks-for-what-comes-back':[(F,"    return res > back ? res - back : 0u;","    (void)back; return res;",1)],
}
FILES=(B,T,E,Y,F,A,'src/keyschema/keyschema.c','src/btree_engine/btnode_io.c')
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
SUITES=(('test_bootstrap',''),('test_repair_log',''),('test_btree_engine','commit_bound'),('test_tree_image',''),('test_alloc','alloc_a_'),('test_keyschema_tree',''),('test_snapshot',''),('test_sync','sync_open_refuses_a_root'),('test_sync_multi','a_retry_with_nothing_changed'),('test_sync_multi','a_device_that_fails_before_the_retry'),('test_fs_reserve',''),('test_fs','cf4c'),('test_fs_admission',''),('test_fs_admission_wall',''))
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
    t0=time.time(); r=sh('cmake --build b -j4 --target '+' '.join(x for x,_ in SUITES),cwd=W)
    if r.returncode: print(n,'DOES NOT BUILD',[l for l in r.stdout.split('\n') if ' error: ' in l or '***' in l][:1],flush=True); bad+=1; continue
    t1=time.time(); by=None; fails=[]
    for x,o in SUITES:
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
