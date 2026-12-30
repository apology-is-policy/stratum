# mut3.py <full.sh's dir abs> <new dir abs> [names]: one fault at a time in fs.c, sync.c, serve.c, fs_pool.c or server.c. The faulted file alone is compiled with the
# build's own command and linked in front of the libraries (or for the object that the program watches), then the named tests run, each in a process of its own.
# Per program: MISSED when no test is red. The controls (no fault, same way of linking) come first and must be green in every test used below.
import sys,os,subprocess,re,json,shlex,time,concurrent.futures as cf
B=sys.argv[1].rstrip('/'); O=sys.argv[2]; os.mkdir(O)
S=B+'/src/'; BD=B+'/b/'
FS='src/fs/fs.c'; SY='src/sync/sync.c'; SV='src/cmd/stratumd/serve.c'; PO='src/cmd/stratumd/fs_pool.c'; NP='src/9p/server.c'
CM='test_corvus_mount'; P9='test_9p_pool'; T9='test_9p'; FR='test_freed'
EX='src/extent/extent_index.c'; CA='src/cas/cas_index.c'
names=lambda t,pat: re.findall(r'(?m)^STM_TEST\((%s)\)'%pat,open(S+'tests/%s.c'%t).read())
TE='test_extent_index'; TD='test_fs_damage'; TS='test_9p_socket'; TM='test_sync_multi'; TH='test_dcache_concurrent'
XE=names(TE,r'ex_damage_near\w+|ex_a_damaged_node\w+|ex_what_is_written_over\w+|ex_what_does_not_decode\w+|ex_a_lookup_reads\w+|ex_what_did_not_read\w+'); XD=names(TD,r'fs_a_node_that_stops\w+'); TG='test_btree_engine'; XG=names(TG,r'engine_a_trylocked_salvage\w+|engine_a_salvage_scan\w+')
assert len(XE)==11 and len(XD)==6 and len(XG)==3,(XE,XD,XG)
EN='src/btree_engine/engine.c'; FS='src/fs/fs.c'; E=[(TE,XE)]; F=[(TD,XD)]; G=[(TG,XG)]
Q=[
('live-no-second-look',EX,'        if (!stm_dataset_status_is_damage(whole)) return whole;\n','        return whole;\n',E+F),
('live-damage-is-a-hole',EX,'    return a->overlaps ? a->passed : a->near;\n','    return STM_OK;\n',E),
('live-only-behind-the-last',EX,'    return a->overlaps ? a->passed : a->near;\n','    return a->near;\n',E),
('live-any-damage',EX,'    return a->overlaps ? a->passed : a->near;\n','    return a->passed;\n',E),
('live-goes-past-want-of-memory',EX,'    if (!stm_dataset_status_is_damage(why)) return 1;\n    uint64_t first = 0,','    uint64_t first = 0,',E),
('a-record-of-the-node-vouches-for-it',EX,'    if (off > c->near_to) c->near = STM_OK;\n','    c->near = STM_OK;\n',E),
('live-the-second-look-stops-too',EX,'                          c->over ? ex_scan_unreadable : NULL, c, ex_around_again);','                          NULL, c, ex_around_again);',E+F),
('live-a-read-gives-up',SY,'            if (stm_dataset_status_is_damage(ls)) break;\n','',F),
('salvage-a-child-has-its-parents-keys',EN,'cb, ctx, salv ? &under : NULL, depth + 1u','cb, ctx, salv, depth + 1u',G),
('salvage-nobody-says-where-it-begins',EN,'    if (i > 0) {\n        c.keys.from','    if (i > node->n_pivots) {\n        c.keys.from',G),
('salvage-nobody-says-where-it-ends',EN,'    if (i < node->n_pivots) {\n        c.keys.to','    if (i > node->n_pivots) {\n        c.keys.to',G),
('salvage-waits',EN,'    if (!trylocked_leg_enter(eng, &outer)) return STM_EBUSY;\n    return locked_leg_exit(eng, outer,\n                           engine_scan_range_salvage_locked(','    if (!trylocked_leg_enter(eng, &outer)) return STM_OK;\n    return locked_leg_exit(eng, outer,\n                           engine_scan_range_salvage_locked(',G),
('near-to-shrinks',EX,'    if (at > c->near_to) c->near_to = at;','    c->near_to = at;',E),
('writers-look-strictly',EX,'    stm_status s = ex_around_live(idx, ino, &a);\n    /* Where','    stm_status s = ex_around(ex_scan_live, idx, ino, &a);\n    /* Where',E+F),
('writers-pass-what-overlaps',EX,'    if (s == STM_OK && a.overlaps) s = a.passed;\n','',E),
('writers-pass-the-range-too',EX,'    return ex_collect_range_locked(idx, ds, ino, first, end - 1u, 0u, out);\n}\n\n/* Damage where a node','    s = ex_collect_range_locked(idx, ds, ino, first, end - 1u, 0u, out);\n    return stm_dataset_status_is_damage(s) ? STM_OK : s;\n}\n\n/* Damage where a node',E),
('the-files-are-not-kept',EX,'    if (!known) ex_damage_met(idx, a);\n','',E),
('any-file-is-of-the-node',EX,'d && ino >= d->first && ino <= d->last && ex_damaged_lasts(d);','d && ex_damaged_lasts(d);',E),
('a-promotion-does-not-ask-for-its-places',EX,'    gs = ex_range_reads_locked(idx, dataset_id, ino, off, off + len);\n','',E+F),
('a-migration-does-not-ask-for-its-places',EX,'    gs = ex_range_reads_locked(idx, dataset_id, ino, src_off, src_off + src_len);\n','',E),
('a-promotion-asks-for-its-first-place',EX,'    gs = ex_range_reads_locked(idx, dataset_id, ino, off, off + len);\n','    gs = ex_range_reads_locked(idx, dataset_id, ino, off, off + 1u);\n',E+F),
('a-record-over-it-all-is-not-taken-alone',EX,'    if (ex_covers(&a) && !a.overlaps && end - a.last.off <= a.last.len) {','    if (false) {',E+F),
('it-is-taken-alone-where-extents-overlap',EX,'ex_covers(&a) && !a.overlaps && end - a','ex_covers(&a) && end - a',E),
('it-is-taken-alone-for-less-than-all',EX,'!a.overlaps && end - a.last.off <= a.last.len) {','!a.overlaps && end != 0u) {',E+F),
('two-pieces-within-it-do-not-ask',EX,'c.alone && (n > 1u || off != c.records[0].off)','c.alone && off != c.records[0].off',E),
('one-elsewhere-within-it-does-not-ask',EX,'c.alone && (n > 1u || off != c.records[0].off)','c.alone && n > 1u',E),
('lost-asks-the-record-alone',EX,'        const bool further = why == STM_OK && c.alone;\n','        const bool further = false;\n',E),
('the-read-counter-looks-strictly',EX,'    ex_around_ctx a = ex_around_at(idx, dataset_id, off);\n    stm_status cs = ex_around_live(idx, ino, &a);\n','    ex_around_ctx a = ex_around_at(idx, dataset_id, off);\n    stm_status cs = ex_around(ex_scan_live, idx, ino, &a);\n',E),
('a-read-takes-damage-for-no-inode',FS,'        } else if (ls != STM_ENOENT) {      /* its','        } else if (false) {      /* its',F),
('a-reflink-takes-damage-for-no-source',FS,'        else if (sls != STM_ENOENT) return sls;\n','',F),
('a-reflink-takes-damage-for-no-target',FS,'        else if (dls != STM_ENOENT) return dls;\n','',F),
('kept-for-ever',EX,'ino <= d->last && ex_damaged_lasts(d);','ino <= d->last;',E),
('the-file-that-asked-alone-is-kept',EX,'    if (first < c->bad_first) c->bad_first = first;\n    if (last > c->bad_last) c->bad_last = last;\n','    c->bad_first = c->bad_last = c->ino;\n',E),
('the-last-node-alone-is-kept',EX,'    if (d->ds != a->ds || !ex_damaged_lasts(d))\n','',E),
('one-dataset-is-kept',EX,'    if (!d) d = &idx->damaged[idx->damaged_next++ % EX_DAMAGED_KEPT];\n','    if (!d) d = &idx->damaged[0];\n',E),
('what-was-kept-lasts-from-its-last-node',EX,'    if (a->bad_first < d->first) d->first = a->bad_first;\n','    d->at = 0u; if (a->bad_first < d->first) d->first = a->bad_first;\n',E),
('one-reading-will-do',EX,'lost && reading < 2; reading++','lost && reading < 1; reading++',F),
('the-changes-own-word-will-do',EX,'lost && reading < 2; reading++','lost && reading < 0; reading++',E+F),
('a-lost-range-is-not-seen',EX,'    must_unlock(&idx->lock);\n    return lost;\n','    must_unlock(&idx->lock);\n    return false;\n',E+F),
('the-drain-does-not-ask',FS,'        if (!fate.unwritable && stm_dataset_status_is_damage(drc))\n','        if (false)\n',F),
('the-drain-asks-of-no-cover',FS,'            to = drc == STM_OK ? hi : at + left;\n','            to = hi;\n',F),
('the-drain-asks-of-the-run-alone',FS,'            from = drc == STM_OK ? lo : at;\n            to = drc == STM_OK ? hi : at + left;\n','            from = at;\n            to = at + left;\n',F),
('the-device-is-not-asked',EN,'    return !eng->vt->ask_again || eng->vt->ask_again(eng->vt_ctx, 0u, why);\n','    return true;\n',E+F),
('asked-and-not-read-anew',EN,'    atomic_store_explicit(&eng->unread_since, stm_mono_ns(), memory_order_release);\n','',G+E),
('any-answer-is-damage',EN,'    if (!eng || !read_is_damage(why)) return false;\n','    if (!eng) return false;\n',G+F),
('unread-one-place',EN,'eng->unread_next = (at + 1u) % ENG_UNREAD_KEPT;','eng->unread_next = 0;',G),
('unread-nothing-is-kept',EN,'    eng->unread[at] = (eng_unread){','    if (false) eng->unread[at] = (eng_unread){',G+E),
('unread-want-of-memory-is-kept',EN,'    if (!read_is_damage(why)) return;\n    uint32_t at','    uint32_t at',E),
('unread-whatever-its-age',EN,'            stm_mono_ns() - u->at < kept) return u->why;','            kept != 1u) return u->why;',G),
('unread-the-place-is-the-node',EN,'u->paddr != paddr || u->gen != gen) continue;','u->paddr != paddr) continue;',G),
('unread-though-in-memory',EN,'salv->kept && !eng_child_mem_acquire(&node->children[i]);','salv->kept;',E),
('unread-the-root-is-read',EN,'kept && cold ? unread_why(eng, eng->root_paddr, eng->root_gen)','false && cold ? unread_why(eng, eng->root_paddr, eng->root_gen)',E),
('unread-any-scan-takes-it',EN,'on_bad, ctx, false);','on_bad, ctx, true);',G),
]
SEED={}
want=sys.argv[3:]
part=os.environ.get('PART','')          # i/n: every n-th fault from the i-th on
if part: i,k=map(int,part.split('/')); want=[q[0] for q in Q[i::k]]
cdb=json.load(open(BD+'compile_commands.json'))
def cmd(prog,f):
    own=[e for e in cdb if e['file']==S+f and '/%s.dir/'%prog in e.get('output',e['command'])]
    lib=[e for e in cdb if e['file']==S+f and '/test_' not in e.get('output',e['command'])]
    e=(own or lib)[0]; a=shlex.split(e['command']); return a,a[a.index('-o')+1],bool(own)
LINK={}
def link(prog):
    if prog not in LINK:
        t=subprocess.run(['ninja','-C',BD,'-t','commands',prog],capture_output=True,text=True).stdout.strip().splitlines()[-1]
        t=re.sub(r'^\s*: && ','',t); t=re.sub(r' && :\s*$','',t); LINK[prog]=shlex.split(t)
    return LINK[prog]
def build(n,f,src,prog,tag):
    d='%s/%s'%(O,n); m='%s/%s'%(d,os.path.basename(f)); o='%s/%s.o'%(d,tag); x='%s/%s'%(d,tag)
    a,obj,own=cmd(prog,f); a=list(a); a[a.index('-o')+1]=o
    k=max(i for i,v in enumerate(a) if v==S+f); a[k]=m; a[1:1]=['-I'+S+os.path.dirname(f),'-w','-Wno-error']
    c=subprocess.run(['nice']+a,cwd=BD,capture_output=True,text=True)
    if c.returncode: return None,'DOES NOT COMPILE '+c.stderr[:400]
    l=list(link(prog)); l[l.index('-o')+1]=x
    if own:
        assert l.count(obj)==1,(prog,obj); l[l.index(obj)]=o
    else:
        i=next(i for i,v in enumerate(l) if v.endswith('.a')); l.insert(i,o)
    c=subprocess.run(['nice']+l,cwd=BD,capture_output=True,text=True)
    if c.returncode: return None,'DOES NOT LINK '+c.stderr[:400]
    return x,None
def run(x,t,log):
    e=dict(os.environ,STM_TEST_ONLY=t); b=time.time()
    try: q=subprocess.run(['nice',x],env=e,capture_output=True,timeout=150); out=(q.stdout+q.stderr).decode(errors='replace'); rc=q.returncode
    except subprocess.TimeoutExpired as y: out=((y.stdout or b'')+(y.stderr or b'')).decode(errors='replace'); rc='time'
    open(log,'a').write('=== %s rc %s %.1f s\n%s\n'%(t,rc,time.time()-b,out))
    ok=rc==0 and '-- 1 passed, 0 failed' in out
    why=(re.findall(r'(?m)^.*(?:FAIL|ASSERT|assert|signal|frees \d+).*$',out) or ['?'])[0].strip()[:130]
    return ok,why
def tail(n):
    f='%s/%s.txt'%(O,n)
    if os.path.exists(f): print('\n'.join('      | '+l[:200] for l in open(f).read().splitlines()[-25:]),flush=True)
def one(q):
    n,f,a,b,P=q; os.mkdir('%s/%s'%(O,n)); s=open(S+f).read()
    if n in SEED:
        fn,a,b=SEED[n]; i=s.rindex(fn); j=s.index(a,i); assert j-i<1500,(n,j-i); s=s[:j]+b+s[j+len(a):]
    elif a is not None:
        if s.count(a)!=1: return n,False,'BAD anchor %d'%s.count(a)
        s=s.replace(a,b)
    open('%s/%s/%s'%(O,n,os.path.basename(f)),'w').write(s)
    red=[]; many=0
    for prog,T in P:
        x,err=build(n,f,s,prog,prog)
        if err: return n,False,err
        for t in T:
            ok,why=run(x,t,'%s/%s.txt'%(O,n)); many+=1
            if not ok and prog==FR and f!=n and 'bytes with a file' not in why and a is not None: why='OTHER RED '+why; return n,False,why
            if not ok: red.append('%s [%s]'%(t,why))
        os.remove(x)
    return n,bool(red),'%d of %d red: %s'%(len(red),many,' | '.join(red)[:700])
C=[('control-%s-%s'%(os.path.basename(f)[:-2],p),f,None,None,[(p,T)]) for f,p,T in ((EX,TE,XE),(EX,TD,XD),(SY,TD,XD),(EN,TE,XE),(EN,TG,XG),(EN,TD,XD),(FS,TD,XD))]
if want: Q=[q for q in Q if q[0] in want]; C=[c for c in C if any(c[1]==q[1] and set(p for p,_ in c[4])&set(p for p,_ in q[4]) for q in Q)]
bad=0; t0=time.time()
with cf.ThreadPoolExecutor(4) as ex:
    for n,red,say in ex.map(one,C):
        good=not red and say.startswith('0 of') and not say.startswith('0 of 0'); bad+=not good; print('%-7s %-36s %s'%('ok' if good else 'BAD',n,say),flush=True); good or tail(n)
    print('controls done %.0f s'%(time.time()-t0),flush=True)
    for n,red,say in ex.map(one,Q):
        bad+=not red; print('%-7s %-36s %s'%('ok' if red else 'MISSED',n,say),flush=True); red or tail(n)
print('END%s %d faults, %d controls, %d not as wanted, %.0f s'%(' part '+part if part else '',len(Q),len(C),bad,time.time()-t0)); sys.exit(bad!=0)
