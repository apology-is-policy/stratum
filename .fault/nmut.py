#!/usr/bin/env python3
"""Planted faults of the key order (img 13, format v39), in a private copy.
nmut.py WORKDIR [NAME...]; nmut.py check: the anchors only. Suites stop at the first that sees the fault."""
import os,subprocess,sys,time
I=os.environ['TREE']
X='src/extent/extent_index.c'; D='src/dirent/dirent.c'; N='src/inode/inode.c'; A='src/xattr/xattr.c'; H='include/stratum/types.h'; Y='src/sync/sync.c'; L='src/alloc/alloc.c'; BT='src/btree/btree.c'
M={
'unchanged':[],
# each number of each key, low byte first again
'every-number-low-first':[(H,"out[i] = (uint8_t)(n >> (56u - 8u * i));","out[i] = (uint8_t)(n >> (8u * i));",1),(H,"n = (n << 8) | in[i];","n |= (uint64_t)in[i] << (8u * i);",1)],
'extent-ino-low-first':[(X,"    stm_put_be64(body, ino);\n","    { le64 v_ = stm_store_le64(ino); memcpy(body, v_.v, 8); }\n",1),(X,"= stm_get_be64(body);","= stm_load_le64(*(const le64 *)(const void *)(body));",1)],
'extent-offset-low-first':[(X,"    stm_put_be64(body + 8, off);\n","    { le64 v_ = stm_store_le64(off); memcpy(body + 8, v_.v, 8); }\n",1),(X,"= stm_get_be64(body + 8);","= stm_load_le64(*(const le64 *)(const void *)(body + 8));",1)],
'dirent-dir-low-first':[(D,"    stm_put_be64(body, dir_ino);\n","    { le64 v_ = stm_store_le64(dir_ino); memcpy(body, v_.v, 8); }\n",1),(D,"= stm_get_be64(body);","= stm_load_le64(*(const le64 *)(const void *)(body));",1)],
'dirent-probe-low-first':[(D,"    stm_put_be64(body + 8, hash_probe);\n","    { le64 v_ = stm_store_le64(hash_probe); memcpy(body + 8, v_.v, 8); }\n",1),(D,"= stm_get_be64(body + 8);","= stm_load_le64(*(const le64 *)(const void *)(body + 8));",1)],
'inode-low-first':[(N,"    stm_put_be64(body, ino);\n","    { le64 v_ = stm_store_le64(ino); memcpy(body, v_.v, 8); }\n",1),(N,"= stm_get_be64(body);","= stm_load_le64(*(const le64 *)(const void *)(body));",1)],
'xattr-ino-low-first':[(A,"    stm_put_be64(body, ino);\n","    { le64 v_ = stm_store_le64(ino); memcpy(body, v_.v, 8); }\n",1),(A,"= stm_get_be64(body);","= stm_load_le64(*(const le64 *)(const void *)(body));",1)],
'xattr-probe-low-first':[(A,"    stm_put_be64(body + 8, hash_probe);\n","    { le64 v_ = stm_store_le64(hash_probe); memcpy(body + 8, v_.v, 8); }\n",1),(A,"= stm_get_be64(body + 8);","= stm_load_le64(*(const le64 *)(const void *)(body + 8));",1)],
# the lookup at an offset
'covers-its-end':[(X,"c->off - c->last.off < c->last.len;","c->off - c->last.off <= c->last.len;",1)],
'next-not-noted':[(X,"        c->next = off;\n","",1)],
'first-step-only':[(X,"        if (s != STM_OK || c->met || first == 0u || back == EX_REACH) return s;\n","        if (s != STM_OK || c->met || first == 0u || back != 0u) return s;\n",1)],
'reach-too-short':[(X,"#define EX_REACH ((uint64_t)EX_LEN_MAX_24BIT)","#define EX_REACH ((uint64_t)8192u * 1024u)",1)],
'step-is-the-reach':[(X,"#define EX_STEP  ((uint64_t)128u * 1024u)","#define EX_STEP  EX_REACH",1)],
'reads-one-past':[(X,"    return c->err != STM_OK || ex_covers(c);\n","    return c->err != STM_OK;\n",1)],
'answer-forgets-next':[(X,"    if (out_next) *out_next = a->next;\n","    (void)out_next;\n",1)],
# what a change collects
'touching-forgets-the-one-before':[(X,"ex_covers(&a) ? a.last.off : a.next;","a.next;",1)],
'touching-takes-the-next':[(X,"ino, first, end - 1u, 0u, out);","ino, first, end, 0u, out);",1)],
'punch-ends-early':[(X,"p->punch_end - 1u, 0u, out);","p->punch_end - 4097u, 0u, out);",1)],
'truncate-starts-late':[(X,"ds, ino, p->threshold, UINT64_MAX, 0u, out);","ds, ino, p->threshold + 1u, UINT64_MAX, 0u, out);",1)],
'shift-starts-at-the-cutoff':[(X,"            delta < 0 ? cutoff - (uint64_t)(-delta) : cutoff, UINT64_MAX, &c);","            cutoff, UINT64_MAX, &c);",1)],
'count-goes-on-after-a-seal':[(X,"    ex_count_upto_ctx *c = ctx;\n    c->n = 0;\n","    ex_count_upto_ctx *c = ctx;\n",1)],
# the listing
'page-ends-one-early':[(D,"    return c->n == c->max;\n","    return c->n + 1u >= c->max;\n",1)],
'cursor-stays-on-the-last':[(D,"last == UINT64_MAX ? UINT64_MAX : last + 1u;","last;",1)],
'tombstones-listed':[(D,"    if (record_is_tombstone(&r) || (c->no_whiteouts","    if ((c->no_whiteouts",1)],
'a-snapshot-shows-whiteouts':[(D,".no_whiteouts = true };",".no_whiteouts = false };",1)],
'probes-wrap':[(D,"    return probe <= STM_DIRENT_PROBE_LAST;","    (void)probe; return true;",1)],
# the freed records' lower bound
'freed-bound-only-rises':[(N,"        if (s->freed_count == 0u || ino < s->freed_scan_lo)","        if (s->freed_count == 0u || ino > s->freed_scan_lo)",1)],
'first-freed-is-the-last':[(N,"        if (ino < c->min_freed) c->min_freed = ino;","        if (c->min_freed == UINT64_MAX || ino > c->min_freed) c->min_freed = ino;",1)],
# 13h: a write reads its own neighbourhood
'cold-looked-for-in-the-whole-file':[(Y,"ino, off, off + len,\n                                                  cold_overlap_cb, &cox);","ino, 0u * len, UINT64_MAX,\n                                                  cold_overlap_cb, &cox);",1)],
'truncate-looks-in-the-whole-file':[(Y,"ino, new_size, UINT64_MAX,","ino, 0u, UINT64_MAX,",1)],
'truncate-takes-the-crossing-cold':[(Y,"{ .from = new_size, .err = STM_OK }","{ .err = STM_OK }",1)],
'an-empty-range-touches':[(X,"    if (off >= end) return STM_OK;\n    return ex_iter_ino(","    return ex_iter_ino(",1)],
'range-taken-for-the-file':[(X,"range ? ex_collect_touching_locked(m, dataset_id, ino,\n                                                       range[0], range[1], &c)","range ? ex_collect_touching_locked(m, dataset_id, ino,\n                                                       0u, range[1], &c)",1)],
'lookup-builds-the-filter':[(L,"    if (!ma->accel_dirty &&\n","    if (accel_ensure_fresh_locked(ma) == STM_OK &&\n",1)],
'an-old-filter-answers':[(L,"    if (!ma->accel_dirty &&\n        (ma->accel_count == 0u ||\n","    if (((!ma->accel_dirty && ma->accel_count == 0u) ||\n",1)],
'changes-do-not-age-the-filter':[(L,"    a->accel_dirty = true;\n}","    a->accel_dirty = a->accel_xor == NULL;\n}",1)],
}
OWN={n:(('test_extent_index',''),('test_alloc',''),('test_sync',''),('test_sync_multi',''),('test_fs_phase8','')) for n in list(M)[list(M).index('cold-looked-for-in-the-whole-file'):]}
# step 13i: one moment, the reader's mark, the tree without memory
M13I={
'scans-of-several-moments':[(X,"    for (uint64_t back = EX_STEP;; ) {\n","    c->next = UINT64_MAX;\n    planted_upto = UINT64_MAX;\n    for (uint64_t back = EX_STEP;; ) {\n",1),(X,"        ex_around_again(c);\n        stm_status s = scan(tree, ino, first, c);\n","        stm_status s = scan(tree, ino, first, c);\n        planted_upto = first - 1u;\n",1),(X,"    c->met  = false;\n    c->next = UINT64_MAX;\n","    c->met  = false;\n",1),(X,"ex_range_keys(ino, first, UINT64_MAX, lo, hi);","ex_range_keys(ino, first, planted_upto, lo, hi);",2),(X,"typedef stm_status (*ex_scan_fn)(","static _Thread_local uint64_t planted_upto;\ntypedef stm_status (*ex_scan_fn)(",1)],
'mark-by-bytes-only':[('src/fs/fs.c',"if (after.bytes == mark.bytes && after.writes == mark.writes) break;","if (after.bytes == mark.bytes) break;",1)],
'read-never-again':[('src/fs/fs.c',"if (after.bytes == mark.bytes && after.writes == mark.writes) break;","(void)after; break;",1)],
'failed-write-not-counted':[('src/dirty_buffer/dirty_buffer.c',"        e->writes++;\n","",1),('src/dirty_buffer/dirty_buffer.c',"        if (upto < run_start + run_len) upto = run_start + run_len;\n","        e->writes++;\n        if (upto < run_start + run_len) upto = run_start + run_len;\n",1)],
'right-half-freed':[(BT,"    if (stm_bt_node_grow_pivots(parent, parent->npivots + 1) != STM_OK ||\n        node_split(parent->pivots[ci].child, &sep, &sep_len, &right) != STM_OK)\n        return false;\n","    if (node_split(parent->pivots[ci].child, &sep, &sep_len, &right) != STM_OK)\n        return false;\n    if (stm_bt_node_grow_pivots(parent, parent->npivots + 1) != STM_OK) {\n        stm_bt_node_free(right);\n        free(sep);\n        return false;\n    }\n",1)],
'flush-keeps-the-delivered':[(BT,"    if (done > 0) {\n","    if (done > 0 && s == STM_OK) {\n",1)],
'flush-drops-the-rest':[(BT,"        internal->nmsgs -= done;\n        memmove(internal->msgs, &internal->msgs[done],\n                internal->nmsgs * sizeof(stm_bt_msg));\n","        internal->nmsgs = 0;\n",1)],
'insert-tells-of-the-flush':[(BT,"(void)flush_messages(root);","s = flush_messages(root);\n        if (s != STM_OK) return s;",1)],
'delete-tells-of-the-flush':[(BT,"        (void)flush_messages(t->root);\n","        if ((s = flush_messages(t->root)) != STM_OK) return s;\n",1)],
'top-frees-the-root':[(BT,"        top->npivots = 0;               /* the root is not top's to free */\n","",1)],
'messages-stay-left':[(BT,"            right->msgs[right->nmsgs++] = *msg;   /* move ownership */\n","            node->msgs[kept++] = *msg;\n",1)],
}
M.update(M13I)
OWN.update({n:(('test_btree',''),('test_alloc','')) for n in M13I})
OWN['scans-of-several-moments']=(('test_extent_index',''),)
for n in ('mark-by-bytes-only','read-never-again','failed-write-not-counted'): OWN[n]=(('test_dirty_buffer',''),('test_fs_write_path',''))
EN='src/btree_engine/engine.c'
# step 13j: a scan of one moment, a read that ends, the rest of a flush
M13J={
'moment-goes-on-in-the-newer-tree':[(EN,"        if (again) {\n            r.have_last = false;\n            again(ctx);\n        }\n","        if (again && attempt == 0u) again(ctx);\n",1),(EN,"        if (r.have_last && !again) {\n","        if (r.have_last) {\n",1)],
'moment-keeps-what-was-given':[(EN,"            r.have_last = false;\n            again(ctx);\n","            r.have_last = false;\n",1)],
'moment-filters-the-second-start':[(EN,"            r.have_last = false;\n            again(ctx);\n","            again(ctx);\n",1)],
'pinned-lookup-goes-on':[(X,"stm_btree_engine_scan_moment_or_trylock(t->eng, t->ebr, lo, EX_KEY_LEN,\n                                                   hi, EX_KEY_LEN, ex_around_cb,\n                                                   ex_around_again, c);","stm_btree_engine_scan_range_or_trylock(t->eng, t->ebr, lo, EX_KEY_LEN,\n                                                  hi, EX_KEY_LEN, ex_around_cb, c);",1)],
'a-scan-keeps-the-last-next':[(X,"        ex_around_again(c);\n        stm_status s = scan(","        stm_status s = scan(",1),(X,"    c->met  = false;\n    c->next = UINT64_MAX;\n","    c->met  = false;\n",1)],
'read-turns-without-end':[('src/fs/fs.c',"            if (turn == FS_READ_TURNS) {\n","            if (turn == 4000u * FS_READ_TURNS) {\n",1)],
'the-last-turn-forgets-the-buffer':[('src/dirty_buffer/dirty_buffer.c',"    if (s == STM_OK && e)\n        overlay_locked(e, req_off, req_off + req_len, (uint8_t *)out_buf);\n    pthread_mutex_unlock(&buf->mu);\n    return s;\n","    (void)e;\n    pthread_mutex_unlock(&buf->mu);\n    return s;\n",1)],
'nothing-left-is-not-read-again':[('src/fs/fs.c',"        if (mark.bytes == 0) {\n            stm_status rs = fs_fill_span(&fill);\n            if (rs != STM_OK) return rs;\n        }\n","",1)],
'flush-forgets-the-rest':[(BT,"    if (done > 0) {\n        internal->nmsgs -= done;\n","    if (done > 0) {\n        internal->nmsgs = 0;\n",1)],
'flush-done-forgets-nothing':[(BT,"    if (done > 0) {\n        internal->nmsgs -= done;\n        memmove(internal->msgs, &internal->msgs[done],\n                internal->nmsgs * sizeof(stm_bt_msg));\n    }\n","    if (s == STM_OK) internal->nmsgs = 0;\n",1)],
}
M.update(M13J)
OWN.update({n:(('test_btree',''),('test_alloc',''),('test_dirty_buffer',''),('test_btree_engine','tombstone'),('test_extent_index',''),('test_fs_write_path','')) for n in M13J})
FILES=(X,D,N,A,H,Y,L,BT,EN,'src/fs/fs.c','src/dirty_buffer/dirty_buffer.c')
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
SUITES=(('test_extent_index',''),('test_dirent',''),('test_xattr',''),('test_inode',''),('test_fs_destroy',''),('test_fs_damage',''),('test_send_recv',''),('test_fs_reserve','directorys_files'),('test_fs_bw',''),('test_corvus_mount',''),('test_fs_open',''),('test_fs_phase8',''),('test_fs',''))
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
