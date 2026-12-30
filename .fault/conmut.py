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
XE=names(TE,r'ex_validate_\w+|ex_a_check_that_goes_on\w+|ex_a_tree_that_fails\w+|ex_a_lookup_reads_what\w+|ex_where_extents\w+'); XD=names(TD,r'fs_two_\w+|fs_a_file_\w+'); XS=names(TS,r'p9_socket_stratumd_names_the_files\w+')
XM=names(TM,r'sync_multi_two_chunks_on_one_first_block\w+'); XH=names(TH,r'dcache_a_write\w+')
assert len(XE)==10 and len(XD)==10 and len(XS)==1 and len(XM)==1 and len(XH)==1,(XE,XD,XS,XM,XH)
E=[(TE,XE)]; F=[(TD,XD)]; G=[(TS,XS)]
Q=[
('a-chain-reaches-as-far-as-its-first',EX,'            if (reach > blocks) blocks = reach;\n','            (void)reach;\n',E),
('a-shorter-one-cuts-the-reach',EX,'            if (reach > blocks) blocks = reach;\n','            blocks = reach;\n',E),
('what-is-next-is-twice-too',EX,'            blocks = r->nblocks;\n            two = false;\n','            blocks = r->nblocks;\n',E),
('the-last-stretch-is-forgotten',EX,'    if (s == STM_OK && two) s = ex_twice_keep(twice, first->paddr, blocks);\n    free(h);\n','    free(h);\n',E),
('stops-all-the-same',EX,'            if (two && !twice) s = STM_ECORRUPT;\n','            if (two) s = STM_ECORRUPT;\n',E),
('goes-on-where-it-may-not',EX,'            if (two && !twice) s = STM_ECORRUPT;\n','            if (two && !twice) two = false;\n',E),
('an-overlap-stops',EX,'    if (m->overlap && !twice) return STM_ECORRUPT;\n','    if (m->overlap) return STM_ECORRUPT;\n',E),
('an-overlap-names-nothing',EX,'(twice.n != 0 || m.overlap)','(twice.n != 0)',E),
('only-the-first-block-is-in-it',EX,'    return lo != 0 && paddr - t->v[lo - 1u].paddr < t->v[lo - 1u].nblocks;\n','    return lo != 0 && paddr == t->v[lo - 1u].paddr;\n',E),
('a-chunk-is-of-no-file',EX,'    if (!hit && r->kind == STM_EXTENT_KIND_COLD && t->n_chunks != 0)\n','    if (0)\n',E),
('chunks-in-no-order',EX,'        if (t->n_chunks != 0) qsort(t->chunks, t->n_chunks, sizeof *t->chunks, ex_hash_cmp);\n','',E),
('named-again',EX,'    t->now.named = true;\n','',E),
('named-for-the-next-too',EX,'    if (ino != t->now.ino) t->now.named = false;\n','',E),
('one-more-than-there-is-room',EX,'    if (out->n < STM_EXTENT_CONFLICTS_NAMED) {\n','    if (out->n <= STM_EXTENT_CONFLICTS_NAMED) {\n',E),
('counts-only-the-named',EX,'    out->files++;\n    if (out->n < STM_EXTENT_CONFLICTS_NAMED) {\n','    if (out->n < STM_EXTENT_CONFLICTS_NAMED) {\n        out->files++;\n',E),
('a-damaged-tree-stays-counted',EX,'        dc->t->out->files = dc->t->before.files;\n','',E),
('a-damaged-tree-stays-named',EX,'        dc->t->out->n = dc->t->before.n;\n','',E),
('all-before-it-is-forgotten',EX,'        t->before.files = out->files;\n        t->before.n = out->n;\n','',E),
('a-tree-that-fails-late-is-not-damaged',EX,'    ex_twice_damage_ctx *dc = ctx_;\n    stm_status ms = stm_dataset_index_mark_damaged(dc->ds_idx, ds, why);\n','    ex_twice_damage_ctx *dc = ctx_; (void)why;\n    stm_status ms = STM_OK;\n',E),
('no-memory-is-no-stretch',EX,'    t->v = v;\n    if (!room) return STM_ENOMEM;\n','    t->v = v;\n    if (!room) return STM_OK;\n',E),
('no-memory-is-no-chunk',EX,'    t->chunks = v;\n    if (!room) return t->err = STM_ENOMEM;\n','    t->chunks = v;\n    if (!room) return STM_OK;\n',E),
('found-is-not-cleared',EX,'    if (found) memset(found, 0, sizeof *found);\n','',E),
('writes-over-it',SY,'writable ? NULL : &s2->conflicts','&s2->conflicts',F),
('never-goes-on',SY,'writable ? NULL : &s2->conflicts','NULL',F),
('a-chunk-by-another-hash',SY,'c->name(c->to, r->paddrs[i], r->length, r->content_hash)','c->name(c->to, r->paddrs[i], r->length, (const uint8_t *)r->paddrs)',F),
('a-chunk-by-its-first-block-only',SY,'    for (uint8_t i = 0; c->err == STM_OK && i < r->n_replicas; i++)\n        c->err = c->name(','    for (uint8_t i = 0; c->err == STM_OK && i < 1; i++)\n        c->err = c->name(',F),
('the-pool-is-not-told',FS,'    popts.read_only    = opts->read_only;\n','',F),
('control-characters',SV,'n == 0 || c < 0x20u ||','n == 0 ||',G),
('the-second-control-set',SV,'(c >= 0x7Fu && c < 0xA0u)','c == 0x7Fu',G),
('a-lone-byte-as-it-is',SV,'const bool no = n == 0 || c < 0x20u ||','const bool no = (n != 0 && c < 0x20u) ||',G),
('text-turned-around',SV,'(c >= 0x2028u && c <= 0x202Eu) || ','',G),
('a-longer-form-is-one',SV,'b[0] < 0xC2u ? 0u','b[0] < 0xC0u ? 0u',G),
('one-cut-short-is-one',SV,'    if (n == 0 || n > len) return 0;\n','    if (n == 0) return 0;\n    if (n > len) { *out = 0x3Fu; return len; }\n',G),
('a-line-without-end',SV,"            memset(l->s + l->n, '.', room + 3u);\n            l->n += room;\n            l->s[l->n + 3u] = '\\0';\n",'',G),
('a-directory-again-and-again',SV,'    if (w->n != 0 && *walked_place(w->at, w->cap * 2u, w->d, ino) != 0) return true;\n','',G),
('deep-ones-from-the-top',SV,'    if (at != 0) line_add(l, (const uint8_t *)"/...", 4u);\n','',G),
('said-twice',SV,'                    said[k] = true;\n','',G),
('no-number',SV,'        if (!said[k])\n','        if (0)\n',G),
('the-refusal-says-not-how',SV,'        if (!opts->read_only)\n            fprintf(stderr, "stratumd: with --read-only','        if (0)\n            fprintf(stderr, "stratumd: with --read-only',G),
('read-only-says-how-to-be-read-only',SV,'    say_conflicts(opts, fs);\n','    fprintf(stderr, "stratumd: with --read-only it is served\\n"); say_conflicts(opts, fs);\n',G),
('behind-a-short-one-is-a-hole',EX,'c->overlaps ? EX_REACH : EX_STEP','EX_STEP',[(TE,XE),(TD,XD)]),
('every-lookup-looks-far',EX,'c->overlaps ? EX_REACH : EX_STEP','EX_REACH',E),
('a-sound-volume-is-marked',EX,'    if (goes_on) idx->overlaps = true;\n','    idx->overlaps = true;\n',E),
('no-volume-is-marked',EX,'    if (goes_on) idx->overlaps = true;\n','',E),
('under-a-pin-it-is-forgotten',EX,'    ex_around_ctx c = ex_around_at(idx, dataset_id, off);\n    return ex_answer(&c, ex_around(ex_scan_pinned','    ex_around_ctx c = { .ds = dataset_id, .off = off };\n    return ex_answer(&c, ex_around(ex_scan_pinned',E),
('in-a-snapshot-it-is-forgotten',EX,'    ex_around_ctx c = ex_around_at(idx, dataset_id, off);\n#ifdef STRATUM_BUILD_TESTING_HOOKS\n    c.hooked','    ex_around_ctx c = { .ds = dataset_id, .off = off };\n#ifdef STRATUM_BUILD_TESTING_HOOKS\n    c.hooked',E),
('a-chunk-is-whole-on-every-device',EX,'ex_asked(m->devices, paddr) ? ex_run_blocks(len) : 1u','ex_run_blocks(len)',E),
('a-chunk-is-nothing-where-nobody-asks',EX,'    ex_run run = { .paddr = paddr,\n','    if (!ex_asked(m->devices, paddr)) return STM_OK;\n    ex_run run = { .paddr = paddr,\n',[(TE,XE),(TM,XM)]),
('a-hot-record-is-asked-on-every-device',EX,'        if (!ex_asked(m->devices, run.paddr)) continue;\n','',E),
('a-hot-file-is-named-where-nobody-asks',EX,'ex_asked(t->devices, r->paddrs[i]) && ex_twice_has','ex_twice_has',E),
('the-writer-keys-otherwise',SY,'.origin_off = wp[k].off,','.origin_off = wp[k].off + 1u,',[(TH,XH)]),
('the-cache-asks-not-whose-it-is',SY,'    memcpy(out + sizeof nonce, h.bytes, STM_CAS_HASH_LEN - sizeof nonce);\n','    memset(out + sizeof nonce, 0, STM_CAS_HASH_LEN - sizeof nonce);\n',F),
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
C=[('control-%s-%s'%(os.path.basename(f)[:-2],p),f,None,None,[(p,T)]) for f,p,T in ((EX,TE,XE),(SY,TD,XD),(FS,TD,XD),(SV,TS,XS),(EX,TM,XM),(EX,TD,XD),(SY,TH,XH))]
if want: Q=[q for q in Q if q[0] in want]; C=[c for c in C if any(c[1]==q[1] and set(p for p,_ in c[4])&set(p for p,_ in q[4]) for q in Q)]
bad=0; t0=time.time()
with cf.ThreadPoolExecutor(4) as ex:
    for n,red,say in ex.map(one,C):
        good=not red and say.startswith('0 of') and not say.startswith('0 of 0'); bad+=not good; print('%-7s %-36s %s'%('ok' if good else 'BAD',n,say),flush=True); good or tail(n)
    print('controls done %.0f s'%(time.time()-t0),flush=True)
    for n,red,say in ex.map(one,Q):
        bad+=not red; print('%-7s %-36s %s'%('ok' if red else 'MISSED',n,say),flush=True); red or tail(n)
print('END%s %d faults, %d controls, %d not as wanted, %.0f s'%(' part '+part if part else '',len(Q),len(C),bad,time.time()-t0)); sys.exit(bad!=0)
