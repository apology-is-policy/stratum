# mut3.py <full.sh's dir abs> <new dir abs> [names]: one fault at a time in fs.c, sync.c, serve.c, fs_pool.c or server.c. The faulted file alone is compiled with the
# build's own command and linked in front of the libraries (or for the object that the program watches), then the named tests run, each in a process of its own.
# Per program: MISSED when no test is red. The controls (no fault, same way of linking) come first and must be green in every test used below.
import sys,os,subprocess,re,json,shlex,time,concurrent.futures as cf
B=sys.argv[1].rstrip('/'); O=sys.argv[2]; os.mkdir(O)
S=B+'/src/'; BD=B+'/b/'
FS='src/fs/fs.c'; SY='src/sync/sync.c'; SV='src/cmd/stratumd/serve.c'; PO='src/cmd/stratumd/fs_pool.c'; NP='src/9p/server.c'
CM='test_corvus_mount'; P9='test_9p_pool'; T9='test_9p'; FR='test_freed'
names=lambda t,pat: re.findall(r'(?m)^STM_TEST\((%s)\)'%pat,open(S+'tests/%s.c'%t).read())
LOG=names(CM,r'corvus_(?:logout_|a_second_logouts|two_logouts)\w+'); DES=names(CM,r'corvus_destroy_\w+'); KEY=names(CM,r'corvus_a_key_is_wiped\w+')
RES=names(P9,r'p9_\w*(?:rest_keeps|never_waits_keeps|small_ones|busy_pays|cut_short)\w+'); RF=names(T9,r'p9_a_read_that_fails\w+'); FRE=names(FR,r'freed_by_\w+')
assert len(LOG)>=13 and len(DES)>=5 and len(RES)==12 and len(RF)==len(KEY)==1 and len(FRE)==2,(len(LOG),len(DES),len(RES),len(RF),len(FRE),len(KEY))
L=[(CM,LOG)]; X=[(CM,DES)]; LX=[(CM,LOG+DES)]; R=[(P9,RES)]; W=[(FR,FRE)]
Q=[
# the logout and the destroy
('wipe-only-on-success',FS,'    if (evicts) fs_wipe_retired(fs);\n','    if (s == STM_OK) fs_wipe_retired(fs);\n',L),
('no-wipe-behind-a-logout',FS,'    if (evicts) fs_wipe_retired(fs);\n','',L),
('waits-with-the-lock-held',FS,'    stm_rwlock_unlock(&fs->global);\n    /* Whatever it answered: with no memory for a map without the key it has\n     * let the cached cleartext go all the same. */\n    if (evicts) fs_wipe_retired(fs);\n','    if (evicts) fs_wipe_retired(fs);\n    stm_rwlock_unlock(&fs->global);\n',L),
('no-wipe-behind-a-destroy',FS,'    fs_wipe_retired(fs);\n    if (s == STM_OK && out) *out = rep;\n','    if (s == STM_OK && out) *out = rep;\n',X),
('a-failed-commit-wipes-not',FS,'    fs_wipe_retired(fs);\n    if (s == STM_OK && out) *out = rep;\n','    if (s == STM_OK) fs_wipe_retired(fs);\n    if (s == STM_OK && out) *out = rep;\n',X),
('a-failed-drop-wipes-not',FS,'        stm_rwlock_unlock(&fs->global);\n        fs_wipe_retired(fs);\n        return s;\n','        stm_rwlock_unlock(&fs->global);\n        return s;\n',X),
('leaves-nothing-to-the-timer',FS,'if (!stm_ebr_settle(epoch, FS_WIPE_WAIT(fs))) fs_wipe_later(fs, epoch);','(void)stm_ebr_settle(epoch, FS_WIPE_WAIT(fs)); (void)fs_wipe_later;',LX),
('the-timer-is-not-woken',FS,'    if (epoch > fs->wipe_epoch) fs->wipe_epoch = epoch;\n    pthread_cond_signal(&fs->dirty_cv);\n','    if (epoch > fs->wipe_epoch) fs->wipe_epoch = epoch;\n',LX),
('the-first-epoch-stays',FS,'    if (epoch > fs->wipe_epoch) fs->wipe_epoch = epoch;\n','    if (fs->wipe_epoch == 0u) fs->wipe_epoch = epoch;\n',L),
('a-later-wipe-is-forgotten',FS,'if (wiped && fs->wipe_epoch == epoch) fs->wipe_epoch = 0u;','if (wiped) fs->wipe_epoch = 0u;',L),
# NOT a fault for a test: `|| looks` gone. The timed wait answers false only if the time has passed at its entry, so it guards the moment between two readings of the clock.
('a-look-puts-a-commit-off',FS,'const bool looks = epoch != 0u && look < due;','const bool looks = epoch != 0u;',L),
('a-wedged-pools-timer-ends',FS,'            ended = true;\n            pthread_mutex_lock(&fs->admit_mu);\n            continue;\n','            (void)ended; return NULL;\n',L),
('a-wedged-pools-timer-tries-on',FS,'            ended = true;\n','',L),
('a-wedged-pool-keeps-the-key',FS,'    const bool evicts = s == STM_OK || wedged;\n','    const bool evicts = !wedged && s == STM_OK;\n',L),
('a-wedged-pool-keeps-the-buffer',FS,'    if (s == STM_OK && wedged)\n        stm_dirty_buffer_drop_dataset(fs->dirty_buffer, dataset_id);\n','',L),
('settles-for-an-epoch-too-early',FS,'    const uint64_t epoch = stm_ebr_current_epoch();\n    if (!stm_ebr_settle','    const uint64_t epoch = stm_ebr_current_epoch() - 1u;\n    if (!stm_ebr_settle',LX),
# the server's frames
('the-workers-frame-stays',PO,'        if (resp->used == 0u) {\n','        if (1) {\n',R),
('the-workers-answer-is-not-counted',PO,'            stratumd_frame_used(&resp, rlen);\n','',R),
('the-workers-little-ones-stay',PO,'                stratumd_frame_sent(&resp);\n','',R),
('the-readers-answer-is-not-counted',PO,'                stratumd_frame_used(&ilr, rlen);\n','',R),
('the-readers-answer-stays',PO,'stratumd_frames_rest(p->fd, &rb->f, ilr);','stratumd_frames_rest(p->fd, &rb->f, &rb->f), (void)ilr;',R),
('the-readers-buffer-stays',PO,'stratumd_frames_rest(p->fd, &rb->f, ilr);','stratumd_frames_rest(p->fd, ilr, ilr);',R),
('the-readers-buffer-is-not-counted',PO,'            stratumd_frame_used(&rb->f, rb->end);\n','',R),
('a-workers-request-is-not-wiped',PO,'    stm_ct_free(sl->req, sl->req_len);\n','    free(sl->req);\n',R),
('a-readers-request-is-not-wiped',PO,'                stratumd_work_end(conn);\n                stm_ct_free(frame, size);\n','                stratumd_work_end(conn);\n                free(frame);\n',R),
('one-cut-short-is-not-wiped',PO,'        if (r != 0) {\n            stm_ct_free(frame, size);\n','        if (r != 0) {\n            free(frame);\n',R),
('small-ones-start-the-time-anew',SV,'    if (len > STRATUMD_FRAME_LITTLE) f->since = stm_mono_ns();\n','    f->since = stm_mono_ns();\n',R),
('no-time-is-taken',SV,'    if (len > STRATUMD_FRAME_LITTLE) f->since = stm_mono_ns();\n','',R),
('wiped-by-the-cap',SV,'    stm_ct_memzero(f->b, f->used);\n#ifdef STRATUM_BUILD_TESTING_HOOKS\n    void (*seen)(const uint8_t *, uint32_t) = stm_stratumd_test_wiped;\n    if (seen) seen(f->b, f->used);\n','    stm_ct_memzero(f->b, f->cap);\n#ifdef STRATUM_BUILD_TESTING_HOOKS\n    void (*seen)(const uint8_t *, uint32_t) = stm_stratumd_test_wiped;\n    if (seen) seen(f->b, f->cap);\n',R),
('nothing-is-wiped',SV,'    stm_ct_memzero(f->b, f->used);\n#ifdef','#ifdef',R),
('all-but-a-byte-is-wiped',SV,'    stm_ct_memzero(f->b, f->used);\n#ifdef','    stm_ct_memzero(f->b, f->used - 1u);\n#ifdef',R),
('freed-as-it-is',SV,'    stratumd_frame_wipe(f);\n    free(f->b);\n','    free(f->b);\n',R),
('the-last-one-counts',SV,'    if (len > f->used) f->used = len;\n','    f->used = len;\n',R),
('a-cut-request-is-not-counted',SV,'    stratumd_frame_used(f, at + (uint32_t)done);\n','    if (r == 0) stratumd_frame_used(f, at + (uint32_t)done);\n',R),
('a-request-is-not-counted',SV,'    stratumd_frame_used(f, at + (uint32_t)done);\n','',R),
('the-serial-loop-never-rests',SV,'    while (1) {\n        stratumd_frames_rest(fd, &req, &resp);\n        /* Read the 4-byte','    while (1) {\n        /* Read the 4-byte',R),
('a-serial-answer-is-not-counted',SV,'                                  &resp_len);\n        if (rc == STM_OK && resp_len == 0u) rc = STM_EPROTOCOL;\n    }\n    stratumd_frame_used(resp, resp_len);\n','                                  &resp_len);\n        if (rc == STM_OK && resp_len == 0u) rc = STM_EPROTOCOL;\n    }\n',R),
('a-failed-read-stays-in-the-frame',NP,'        stm_ct_memzero(wp, count);\n','',[(T9,RF)]),
# what the ways of a file's bytes free
('rmw-scratch',FS,'                                                     fate);\n    stm_ct_free(scratch, (size_t)a_len);\n','                                                     fate);\n    free(scratch);\n',W),
('rmw-scratch-of-a-failed-read',FS,'if (rs != STM_OK) { stm_ct_free(scratch, (size_t)a_len); return rs; }','if (rs != STM_OK) { free(scratch); return rs; }',W),
('read-scratch',FS,'        stm_ct_free(scratch, (size_t)(a_end - a_off));\n','        free(scratch);\n',W),
('cutover-prefix',FS,'        stm_ct_free(prefix, BLK);\n','        free(prefix);\n',W),
('combined',FS,'                                            (size_t)aligned_size);\n        }\n        stm_ct_free(combined, (size_t)aligned_size);\n','                                            (size_t)aligned_size);\n        }\n        free(combined);\n',W),
('grown-prefix',FS,'        stm_ct_free(prefix, block_size);\n','        free(prefix);\n',W),
('cache-entry',SY,'    size_t total = sizeof *e + e->len;\n    stm_ct_memzero(e, total);\n','',W),
('truncated-extent',SY,'                                                        past_n_extents > 0u);\n        stm_ct_memzero(plain, rec.len);\n','                                                        past_n_extents > 0u);\n',W),
('to-the-cold',SY,'    stm_ct_memzero(plain, E->len);\n    free(plain);\n    plain = NULL;\n','    free(plain);\n    plain = NULL;\n',W),
('promoted-in-spans',SY,None,None,W),
('key-table',SY,'    size_t total = dek_map_bytes(m->cap);\n    stm_ct_memzero(m, total);\n','',[(CM,KEY)]),
]
SEED={ # an anchor that stands several times: the function it is meant in
 'promoted-in-spans':('static stm_status promote_publish(','    stm_ct_memzero(plain, j->rec.len);\n',''),
}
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
C=[('control-%s-%s'%(os.path.basename(f)[:-2],p),f,None,None,[(p,T)]) for f,p,T in ((FS,CM,LOG+DES),(PO,P9,RES),(SV,P9,RES),(NP,T9,RF),(FS,FR,FRE),(SY,FR,FRE),(SY,CM,KEY))]
if want: Q=[q for q in Q if q[0] in want]; C=[c for c in C if any(c[1]==q[1] and set(p for p,_ in c[4])&set(p for p,_ in q[4]) for q in Q)]
bad=0; t0=time.time()
with cf.ThreadPoolExecutor(4) as ex:
    for n,red,say in ex.map(one,C):
        good=not red and say.startswith('0 of') and not say.startswith('0 of 0'); bad+=not good; print('%-7s %-36s %s'%('ok' if good else 'BAD',n,say),flush=True); good or tail(n)
    print('controls done %.0f s'%(time.time()-t0),flush=True)
    for n,red,say in ex.map(one,Q):
        bad+=not red; print('%-7s %-36s %s'%('ok' if red else 'MISSED',n,say),flush=True); red or tail(n)
print('END%s %d faults, %d controls, %d not as wanted, %.0f s'%(' part '+part if part else '',len(Q),len(C),bad,time.time()-t0)); sys.exit(bad!=0)
