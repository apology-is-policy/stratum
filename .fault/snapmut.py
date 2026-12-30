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
XE=names(TE,r'ex_where_extents\w+|ex_a_file_of_a_captured\w+|ex_a_lookup_reads_what\w+|ex_every_lookup_answers\w+'); XD=names(TD,r'fs_a_snapshots_file\w+|fs_a_file_whose_extents\w+')
assert len(XE)==4 and len(XD)==2,(XE,XD)
E=[(TE,XE)]; F=[(TD,XD)]
Q=[
('no-snapshot-is-asked',EX,'    if (!c.overlaps && off > EX_STEP)\n','    if (!c.overlaps && off > EX_STEP && root_gen == 0)\n',E+F),
('the-first-step-is-asked-too',EX,'    if (!c.overlaps && off > EX_STEP)\n','    if (!c.overlaps)\n',E),
('each-answer-is-forgotten',EX,'    oldest->asked = ++idx->captured_asked;\n','    oldest->asked = 0u * ++idx->captured_asked;\n',E),
('what-is-read-is-not-kept',EX,'        e->asked = ++idx->captured_asked;\n        const bool','        const bool',E),
('the-newest-goes',EX,'if (idx->captured[i].asked < oldest->asked) oldest','if (idx->captured[i].asked > oldest->asked) oldest',E),
('any-tree-is-this-one',EX,'        if (e->asked == 0u || e->ino != ino ||\n            memcmp(e->root, t->csum, sizeof e->root) != 0) continue;\n','        if (e->asked == 0u || e->ino != ino) continue;\n',E),
('any-file-is-this-one',EX,'        if (e->asked == 0u || e->ino != ino ||\n','        if (e->asked == 0u ||\n',E),
('the-answer-is-kept-as-no',EX,'    oldest->overlaps = c.overlaps;\n','    oldest->overlaps = false;\n',E),
('the-answer-is-kept-as-yes',EX,'    oldest->overlaps = c.overlaps;\n','    oldest->overlaps = true;\n',E),
('the-first-answer-is-no',EX,'    must_unlock(&idx->captured_lock);\n    return c.overlaps;\n','    must_unlock(&idx->captured_lock);\n    return false;\n',E+F),
('a-walk-that-failed-is-kept',EX,'        c.err != STM_OK) return false;\n','        0) return false;\n',E),
('one-that-touches-overlaps',EX,'    c->overlaps = off < c->end;\n','    c->overlaps = off <= c->end;\n',E),
('an-end-without-its-beginning',EX,'    c->end = off + r.len;\n    return c->overlaps;\n','    c->end = r.len;\n    return c->overlaps;\n',E),
('goes-on-behind-the-first',EX,'    c->end = off + r.len;\n    return c->overlaps;\n','    c->end = off + r.len;\n    return 0;\n',E),
('half-as-many-are-kept',EX,'#define EX_CAPTURED_KEPT 64u','#define EX_CAPTURED_KEPT 32u',E),
('one-less-is-kept',EX,'    for (unsigned i = 1; i < EX_CAPTURED_KEPT; i++)\n        if (idx->captured[i].asked','    for (unsigned i = 1; i < EX_CAPTURED_KEPT - 1u; i++)\n        if (idx->captured[i].asked',E),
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
C=[('control-%s-%s'%(os.path.basename(f)[:-2],p),f,None,None,[(p,T)]) for f,p,T in ((EX,TE,XE),(EX,TD,XD))]
if want: Q=[q for q in Q if q[0] in want]; C=[c for c in C if any(c[1]==q[1] and set(p for p,_ in c[4])&set(p for p,_ in q[4]) for q in Q)]
bad=0; t0=time.time()
with cf.ThreadPoolExecutor(4) as ex:
    for n,red,say in ex.map(one,C):
        good=not red and say.startswith('0 of') and not say.startswith('0 of 0'); bad+=not good; print('%-7s %-36s %s'%('ok' if good else 'BAD',n,say),flush=True); good or tail(n)
    print('controls done %.0f s'%(time.time()-t0),flush=True)
    for n,red,say in ex.map(one,Q):
        bad+=not red; print('%-7s %-36s %s'%('ok' if red else 'MISSED',n,say),flush=True); red or tail(n)
print('END%s %d faults, %d controls, %d not as wanted, %.0f s'%(' part '+part if part else '',len(Q),len(C),bad,time.time()-t0)); sys.exit(bad!=0)
