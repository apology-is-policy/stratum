# earlygh.py <dir with src/ and the build b/> <new dir abs> [names]: earlymut.py for GitHub: one fault at a time in src/src/fs/fs.c against the timed commit that comes early, and drains again. Built with bld1's own commands
# (fst.sh builds it first). MISSED when no test is red; the control (no fault, linked the same way) comes first.
import sys,os,subprocess,re,json,shlex,time,concurrent.futures as cf
B=sys.argv[1].rstrip('/'); O=sys.argv[2]; os.mkdir(O)
S=B+'/src/'; BD=B+'/b/'
FS='src/fs/fs.c'; TT='test_fs_commit_timer'; FR='-'
T=re.findall(r'(?m)^STM_TEST\((commit_timer_(?:comes_|that_failed|drains_again|waits_for_|does_not_come|begins_ahead|is_not_put_off|runs_beside|tries_again|drains_beside)\w+)\)',open(S+'tests/%s.c'%TT).read()); assert len(T)==17,T
A=[(TT,T)]
Q=[
('half-is-all',FS,'room / 2u < FS_EARLY_NODES ? room / 2u : FS_EARLY_NODES','room < FS_EARLY_NODES ? room : FS_EARLY_NODES',A),
('no-limit-in-nodes',FS,'room / 2u < FS_EARLY_NODES ? room / 2u : FS_EARLY_NODES','room / 2u',A),
('the-limit-is-a-quarter',FS,'#define FS_EARLY_NODES (UINT64_C(128) *','#define FS_EARLY_NODES (UINT64_C(4) *',A),
('from-none-on',FS,'    return fs_sat_add(none, room','    return fs_sat_add(0u, room',A),
('small-pools-too',FS,'    if (room < FS_EARLY_LEAST) return UINT64_MAX;\n','',A),
('early-stays',FS,'    fs->early = false;\n','',A),
('where-stays',FS,'    fs->early_from = s == STM_OK ? fs_admit_early_from(fs) : UINT64_MAX;\n','    if (fs->early_from == 0u || fs->early_from == UINT64_MAX) fs->early_from = s == STM_OK ? fs_admit_early_from(fs) : UINT64_MAX;\n',A),
('nobody-wakes-it',FS,'        FS_TIMER_COUNT(timer_early);\n        pthread_cond_signal(&fs->dirty_cv);\n','        FS_TIMER_COUNT(timer_early);\n',A),
('early-is-not-asked',FS,'since != failed && !fs->early;','since != failed;',A),
('failed-is-hurried',FS,'since == failed ? again : by_clock ? ahead : 1u;','fs->early ? 1u : since == failed ? again : ahead;',A),
('drains-once',FS,'    } while (s == STM_OK && files > FS_TIMER_FEW','    } while (false && s == STM_OK && files > FS_TIMER_FEW',A),
('few-is-none',FS,'#define FS_TIMER_FEW 64u','#define FS_TIMER_FEW 0u',A),
('few-is-many',FS,'#define FS_TIMER_FEW 64u','#define FS_TIMER_FEW 128u',A),
('any-fewer-will-do',FS,'files < before - before / 4u','files < before',A),
('as-many-will-do',FS,'files < before - before / 4u','before != 0u',A),
('it-waits-for-ever',FS,'stm_mono_ns() - since < fs->timer_ns','since != 0u',A),
('two-intervals',FS,'stm_mono_ns() - since < fs->timer_ns','stm_mono_ns() - since < 2u * fs->timer_ns',A),
('never-ahead',FS,'ahead = end - fs->timer_ns / 4u;','ahead = end;',A),
('always-ahead',FS,'fs_timer_files(fs, FS_TIMER_FEW + 1u) <= FS_TIMER_FEW','false',A),
('ahead-by-half',FS,'ahead = end - fs->timer_ns / 4u;','ahead = end - fs->timer_ns / 2u;',A),
('it-looks-once',FS,'            ahead = next < end ? next : end;','            ahead = next > end ? next : end;',A),
('each-change-anew',FS,'    if (fs->dirty_since != 0u) return;\n','',A),
('put-off-from-its-time',FS,'            *soon = nameless && now < *until;','            *soon = nameless && now < since + fs->timer_ns + more;',A),
('put-off-for-ever',FS,'            *soon = nameless && now < *until;','            *soon = nameless;',A),
('put-off-once',FS,'        if (since != failed) until = 0;\n','',A),
('put-off-for-the-drain',FS,'                if (until != 0u && stm_mono_ns() >= until) return room;\n','',A),
('until-stays-behind-a-failure',FS,'         * one that shuts others out. */\n        until = 0;\n','         * one that shuts others out. */\n',A),
('put-off-from-when-it-began',FS,'*until = (now < due ? due : now) + more;','*until = now + more;',A),
('ahead-and-failed-waits-an-interval',FS,'        if (now < end) {                /* it began','        if (false) {                /* it began',A),
('the-files-are-not-counted',FS,'            *files += n;\n','',A),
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
if want: Q=[q for q in Q if q[0] in want]
C=[('control',FS,None,None,A)]
bad=0; t0=time.time()
with cf.ThreadPoolExecutor(4) as ex:
    for n,red,say in ex.map(one,C):
        good=not red and say.startswith('0 of') and not say.startswith('0 of 0'); bad+=not good; print('%-7s %-36s %s'%('ok' if good else 'BAD',n,say),flush=True); good or tail(n)
    print('controls done %.0f s'%(time.time()-t0),flush=True)
    for n,red,say in ex.map(one,Q):
        bad+=not red; print('%-7s %-36s %s'%('ok' if red else 'MISSED',n,say),flush=True); red or tail(n)
print('END%s %d faults, %d controls, %d not as wanted, %.0f s'%(' part '+part if part else '',len(Q),len(C),bad,time.time()-t0)); sys.exit(bad!=0)
