# allocmut.py <alc.sh's dir abs> <new dir abs> [names]: one fault at a time in alloc.c or btree.c of S=: the faulted file is compiled with ASan + UBSan
# and linked with the other objects of <alc.sh's dir>, then the named tests run, each in a process. `=`: a change that must alter no answer (control).
import sys,os,subprocess,re,concurrent.futures as cf
W=os.environ['S']; B=sys.argv[1]; O=sys.argv[2]; os.mkdir(O)
A='src/alloc/alloc.c'; T='src/btree/btree.c'
WK='alloc_the_map_finds_what_a_scan_finds'; LI='alloc_a_gap_a_block_longer_is_the_last_choice'; NT='alloc_a_place_with_a_range_in_it_is_refused'; RI='alloc_a_place_that_a_range_reaches_into_is_refused'; DL='alloc_a_drains_last_choice_lies_behind_its_mark'; R2='alloc_with_room_for_two_the_first_gap_of_four_is_cut'; RA='btree_a_scan_of_a_range_sees_all_of_it'; RB='btree_a_scan_of_a_range_leaves_the_rest_alone'
Q=[
('=nothing',A,'','',['']),
('=nothing-in-the-tree',T,'','',[RA,RB]),
('=a-scan-goes-into-the-child-behind',T,'st->hi_key, st->hi_len) < 0;\n}','st->hi_key, st->hi_len) <= 0;\n}',[RA]),
('=the-spare-is-looked-for-though-met',A,' && !ctx->have_spare)\n        s = reserve_look',')\n        s = reserve_look',[WK,LI]),
('an-exact-request-stops-at-one-longer',A,'.least = ctx->nblocks, .skips = true }','.least = ctx->nblocks }',[WK,LI]),
('an-exact-request-passes-its-length',A,'.least = ctx->nblocks, .skips = true }','.least = ctx->nblocks + 2u }',[WK,LI]),
('room-for-two-stops-at-three',A,'.skips = ctx->room <= 2u','.skips = false',[WK,R2]),
('up-to-passes-three',A,'.skips = ctx->room <= 2u','.skips = true',[WK]),
('up-to-passes-two',A,'.least = 2u, .skips','.least = 3u, .skips',[WK]),
('first-fit-passes-its-length',A,'if (ctx->first_fit) return (stm_free_map_want){ .least = ctx->nblocks };','if (ctx->first_fit) return (stm_free_map_want){ .least = ctx->nblocks + 1u };',['']),
('no-spare-is-looked-for',A,'        s = reserve_look_locked(a, ctx, at, (stm_free_map_want){ .least = ctx->nblocks + 1u });\n','        (void)0;\n',[WK,LI]),
('the-spare-from-the-front',A,'reserve_look_locked(a, ctx, at, (stm_free_map_want){ .least','reserve_look_locked(a, ctx, a->data_first_block, (stm_free_map_want){ .least',[WK,DL]),
('the-spare-though-one-is-found',A,'if (s == STM_OK && !ctx->found && !ctx->upto','if (s == STM_OK && !ctx->upto',[WK,LI]),
('the-gap-across-the-mark-is-passed-by',A,'if (s == STM_OK && !ctx->found) s = reserve_look','if (s == STM_OK) s = reserve_look',[WK]),
('the-mark-is-asked-from-the-front',A,'        at = ctx->from;\n        s = stm_free_map_run_of(a->map, at, &gap);','        s = stm_free_map_run_of(a->map, ctx->from, &gap);',[WK]),
('none-there-is-an-error',A,'return s == STM_ENOENT ? STM_OK : s;\n}\n\n/* The first place','return s;\n}\n\n/* The first place',[WK]),
('a-reserve-is-not-told',A,'    stm_free_map_taken(a->map, ctx.found_start, ctx.found_len);\n','    (void)0;\n',[WK]),
('an-unreserve-is-not-told',A,'    stm_free_map_given(a->map, start, length);\n','',[WK]),
('a-sweep-is-not-told',A,'            stm_free_map_given(a->map, e->start_block, e->length_blocks);\n','',[WK]),
('a-load-is-not-told',A,'    stm_free_map_reset(a->map);\n','',[WK]),
('the-spare-without-room',A,'!ctx->have_spare || ctx->room <= ctx->nblocks) return;','!ctx->have_spare) return;',['']),
('the-spare-forgets-its-cut',A,'    ctx->cut         = ctx->spare_cut;\n','',['']),
('the-gap-across-the-mark-is-not-seen',A,'            ctx->found = reserve_gap_from(ctx, gap.start, gap.len);\n            at = gap.start + gap.len;\n','            at = gap.start + gap.len;\n',[WK]),
('a-mark-in-a-range-is-an-error',A,'        if (s == STM_ENOENT) s = STM_OK;\n    }\n','    }\n',[WK]),
('refused-memory-is-no-gap-across-the-mark',A,'        if (s == STM_ENOENT) s = STM_OK;\n    }\n','        s = STM_OK;\n    }\n',[WK]),
('a-neighbour-that-cannot-be-read-is-taken',A,'    if (s != STM_ENOENT) return s;\n    *out = true;\n','    if (s == STM_OK) return s;\n    *out = true;\n',[WK]),
('the-found-place-is-not-asked',A,'    s = alloc_place_is_free(a, ctx.found_start, ctx.found_len);\n','',[NT,RI]),
('what-reaches-into-the-place-is-not-asked',A,'const uint64_t from = behind > step ? behind - step : 0u;','const uint64_t from = to > start ? start : 0u; if (to <= start) break;',[RI]),
('what-reaches-in-from-afar-is-not-asked',A,'while (to != 0u && !p.before && !p.taken);','while (0);',[RI]),
('the-first-block-alone-is-asked',A,'if (start < p->end && (start >= p->start ||','if (start <= p->start && (start >= p->start ||',[NT]),
('one-that-ends-in-front-reaches-in',A,'len > p->start - start))','len >= p->start - start))',[WK]),
('the-found-place-is-asked-for-its-first-block-alone',A,'uint64_t to = p.end, step = 64u;','uint64_t to = start + 1u, step = 64u;',[NT]),
('the-found-place-is-asked-but-for-its-last-block',A,'alloc_place p = { .start = start, .end = start + len };','alloc_place p = { .start = start, .end = start + len - 1u };',[NT]),
('what-is-further-in-front-than-an-extent-is-not-asked',A,'while (to != 0u && !p.before && !p.taken);','while (to != 0u && !p.before && !p.taken && step < 2048u);',[RI]),
('a-taken-neighbour-is-free',A,'    if (s != STM_ENOENT) return s;\n    *out = true;\n','    if (s != STM_ENOENT) return s;\n',[WK]),
('the-ranges-behind-the-region-too',A,'stm_btree_scan(a->tree, lo, 8, hi, 8, alloc_ranges_cb, &c)','stm_btree_scan(a->tree, lo, 8, NULL, 0, alloc_ranges_cb, &c)',[WK]),
('the-ranges-in-front-of-the-region-too',A,'stm_btree_scan(a->tree, lo, 8, hi, 8, alloc_ranges_cb, &c)','stm_btree_scan(a->tree, NULL, 0, hi, 8, alloc_ranges_cb, &c)',[WK]),
('a-pending-range-is-free',A,'    (void)refcount;   /* PENDING (refcount=0) entries still occupy space */\n    return ctx->fn(','    if (refcount == 0u) return 0;\n    return ctx->fn(',[WK]),
('a-scan-moves-nothing-down',T,'    stm_status fs = flush_range_recursive(t->root, &st);\n','    stm_status fs = STM_OK;\n',[RA]),
('a-scan-moves-the-first-child-down',T,'        stm_status s = flush_range_recursive(node->pivots[i].child, st);\n        if (s != STM_OK) return s;\n','        return flush_range_recursive(node->pivots[i].child, st);\n',[RA]),
('a-scan-moves-the-root-down-only',T,'        stm_status s = flush_range_recursive(node->pivots[i].child, st);\n        if (s != STM_OK) return s;\n','        break;\n',[RA]),
('a-scan-moves-everything-down',T,'    for (uint32_t i = first_in_range(node, st);\n         i < node->npivots && begins_in_range(node, i, st); i++) {','    for (uint32_t i = 0; i < node->npivots; i++) {',[RB]),
('a-scan-moves-down-what-is-in-front',T,'    for (uint32_t i = first_in_range(node, st);\n         i','    for (uint32_t i = 0;\n         i',[RB]),
('a-scan-moves-down-what-is-behind',T,'         i < node->npivots && begins_in_range(node, i, st); i++) {','         i < node->npivots; i++) {',[RB]),
('a-scan-begins-a-child-late',T,'    const uint32_t start_ci = first_in_range(node, st);\n','    const uint32_t start_ci = first_in_range(node, st) + 1u;\n',[RA]),
('a-scan-ends-with-its-first-child',T,'    for (uint32_t i = start_ci; i < node->npivots && begins_in_range(node, i, st); i++)','    for (uint32_t i = start_ci; i <= start_ci; i++)',[RA]),
]
assert len({q[0] for q in Q})==len(Q)
SRC={f:open(W+'/'+f,encoding='utf-8').read() for f in (A,T)}
want=sys.argv[3:]
if want and want[0].startswith('part='): k,m=map(int,want[0][5:].split('/')); want=[q[0] for q in Q if q[0][0]!='='][k-1::m]+[q[0] for q in Q if q[0][0]=='=']
Q=[q for q in Q if not want or q[0] in want or q[0].startswith('=nothing')]
bad=[(q[0],SRC[q[1]].count(q[2])) for q in Q if q[2] and SRC[q[1]].count(q[2])!=1]
if bad: print('ANCHORS',bad); sys.exit(1)
sh=lambda c: subprocess.run(c,capture_output=True,text=True).stdout.split()
env=dict(os.environ,SDKROOT=sh(['xcrun','--show-sdk-path'])[0])
CC=['nice','clang','-std=c17','-g','-O1','-fsanitize=address,undefined','-fno-sanitize-recover=undefined','-DSTRATUM_BUILD_TESTING_HOOKS','-D_DARWIN_C_SOURCE','-I'+W+'/include','-I'+W+'/src','-w']+sh(['pkg-config','--cflags','libsodium'])
LIB=sh(['pkg-config','--libs','libsodium'])
OBJ=[B+'/asan.o/'+f for f in sorted(os.listdir(B+'/asan.o')) if not f.startswith('tests_test_')]
def one(q):
    n,f,a,b,tests=q; k=n.lstrip('='); c='%s/%s.c'%(O,k); x='%s/%s'%(O,k); src=SRC[f]
    open(c,'w',encoding='utf-8').write(src.replace(a,b) if a else src)
    prog='test_alloc' if f==A else 'test_btree'; own=B+'/asan.o/'+('alloc_alloc.o' if f==A else 'btree_btree.o'); assert own in OBJ
    r=subprocess.run(CC+['-I'+W+'/'+os.path.dirname(f),c]+[o for o in OBJ if o!=own]+[B+'/asan.o/tests_'+prog+'.o','-Wl,-undefined,dynamic_lookup']+LIB+['-o',x],capture_output=True,text=True,env=env)
    if r.returncode: return n,'DOES NOT COMPILE',r.stderr[:300]
    out=[]
    for t in tests:
        try: r=subprocess.run(['nice',x],capture_output=True,timeout=90,env=dict(env,STM_TEST_ONLY=t) if t else env)
        except subprocess.TimeoutExpired: out.append(('TIME OUT','')); continue
        s=(r.stdout+r.stderr).decode(errors='replace'); open('%s.%s.txt'%(x,t or 'all'),'w').write(s)
        ran=re.search(r'-- (\d+) passed, (\d+) failed',s); assert ran and (not t or int(ran.group(1))+int(ran.group(2))==1),(n,t,s[-300:])
        m=re.search(r'(?m)^.*(a reserve of|ERROR: AddressSanitizer|runtime error|FAIL ).*$',s)
        out.append(('green','') if r.returncode==0 else ('red',(m.group(0) if m else '?').replace(W,'')[:130]))
    os.remove(x)
    v='red' if any(o[0]=='red' for o in out) else out[0][0] if len({o[0] for o in out})==1 else 'TIME OUT'
    return n,v,' / '.join('%s'%o[1] for o in out if o[1])
no=0
with cf.ThreadPoolExecutor(4) as ex:
    for n,v,why in ex.map(one,Q):
        ok=(v=='green') if n[0]=='=' else (v=='red'); no+=not ok
        print('%-7s %-45s %s %s'%('' if ok else ('BAD' if n[0]=='=' or v=='DOES NOT COMPILE' else 'MISSED'),n,v,why),flush=True)
print('END %d faults, %d controls, %d not as wanted'%(sum(q[0][0]!='=' for q in Q),sum(q[0][0]=='=' for q in Q),no))
