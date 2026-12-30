# mut3.py <full.sh's dir abs> <new dir abs> [names]: one fault at a time in fs.c, sync.c, serve.c, fs_pool.c or server.c. The faulted file alone is compiled with the
# build's own command and linked in front of the libraries (or for the object that the program watches), then the named tests run, each in a process of its own.
# Per program: MISSED when no test is red. The controls (no fault, same way of linking) come first and must be green in every test used below.
import sys,os,subprocess,re,json,shlex,time,concurrent.futures as cf
B=sys.argv[1].rstrip('/'); O=sys.argv[2]; os.mkdir(O)
S=B+'/src/'; BD=B+'/b/'
FS='src/fs/fs.c'; SY='src/sync/sync.c'; SV='src/cmd/stratumd/serve.c'; PO='src/cmd/stratumd/fs_pool.c'; NP='src/9p/server.c'
AD='test_fs_admission'
names=lambda t,pat: re.findall(r'(?m)^STM_TEST\((%s)\)'%pat,open(S+'tests/%s.c'%t).read())
XA=names(AD,r'fs_a_files_claims_are_found\w+|fs_adjacent_buffered_writes\w+')
assert len(XA)==2,XA
A=[(AD,XA)]
Q=[
('claims-every-one-is-looked-at',FS,'    for (size_t i = fs_admit_ino_slot(ds, ino, slots); fs->admit_iou_at[i] != 0u;','    for (size_t i = 0; fs->admit_iou_at[i] != 0u;',A),
('claims-any-is-the-files',FS,'        if (u->c.ds == ds && u->c.ino == ino) return u;\n    }\n    return NULL;','        return u;\n    }\n    return NULL;',A),
('claims-the-table-does-not-follow',FS,'    for (uint32_t i = 0; i < fs->admit_iou_n; i++) fs_iou_place(nt, i, at, cap * 2u);\n','',A),
('claims-the-places-stay-behind-a-commit',FS,'        memset(fs->admit_iou_at, 0, (size_t)fs->admit_iou_cap * 2u * sizeof *fs->admit_iou_at);\n','        (void)0;\n',A),
('claims-one-place-off',FS,'    at[k] = i + 1u;\n','    at[k] = i + 2u;\n',A),
('claims-all-in-one-heap',FS,'    size_t k = fs_admit_ino_slot(iou[i].c.ds, iou[i].c.ino, slots);\n    while (at[k] != 0u)','    size_t k = 0;\n    while (at[k] != 0u)',A),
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
            if not ok and False and f!=n and 'bytes with a file' not in why and a is not None: why='OTHER RED '+why; return n,False,why
            if not ok: red.append('%s [%s]'%(t,why))
        os.remove(x)
    return n,bool(red),'%d of %d red: %s'%(len(red),many,' | '.join(red)[:700])
C=[('control-%s-%s'%(os.path.basename(f)[:-2],p),f,None,None,[(p,T)]) for f,p,T in ((FS,AD,XA),)]
if want: Q=[q for q in Q if q[0] in want]; C=[c for c in C if any(c[1]==q[1] and set(p for p,_ in c[4])&set(p for p,_ in q[4]) for q in Q)]
bad=0; t0=time.time()
with cf.ThreadPoolExecutor(4) as ex:
    for n,red,say in ex.map(one,C):
        good=not red and say.startswith('0 of') and not say.startswith('0 of 0'); bad+=not good; print('%-7s %-36s %s'%('ok' if good else 'BAD',n,say),flush=True); good or tail(n)
    print('controls done %.0f s'%(time.time()-t0),flush=True)
    for n,red,say in ex.map(one,Q):
        bad+=not red; print('%-7s %-36s %s'%('ok' if red else 'MISSED',n,say),flush=True); red or tail(n)
print('END%s %d faults, %d controls, %d not as wanted, %.0f s'%(' part '+part if part else '',len(Q),len(C),bad,time.time()-t0)); sys.exit(bad!=0)
