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
XE=names(TE,r'ex_validate_with\w+|ex_validate_without_memory\w+|ex_what_did_not_read\w+|ex_a_record_that_does_not_decode\w+|ex_where_extents\w+|ex_each_window_of_a_captured\w+|ex_captured_files\w+|ex_a_captured_extent\w+|ex_damage_near\w+|ex_a_damaged_node\w+|ex_a_lookup_beside_a_damaged\w+|ex_what_a_node_had\w+|ex_a_lookup_reads_what\w+|ex_every_lookup_answers\w+'); XD=names(TD,r'fs_a_snapshots?_\w+|fs_a_rollback_\w+')
assert len(XE)==19 and len(XD)==30,(XE,XD)
SE='src/send_recv/send.c'; RE='src/send_recv/recv.c'; TR='test_send_recv'; XR=names(TR,r'recv_refuses_an_extent_\w+'); assert len(XR)==4,XR
TL='test_fs_snapshot_lists'; XL=names(TL,r'\w*names_a_free_block\w*|\w*naming_a_free_block\w*|fs_rollback_refuses_a_view\w*'); assert len(XL)==1,XL
XM=names(TM,r'sync_multi_a_pool_opens_with_blocks_freed\w+|sync_multi_the_same_blocks_on_a_device_that_stays\w+'); assert len(XM)==3,XM
TP='test_snapshot'; XP=names(TP,r'snap_each_block\w+|snap_every_node_of\w+'); assert len(XP)==2,XP
P=[(TP,XP)]; SN='src/snapshot/snapshot.c'; DT='src/snapshot/dead_tree.c'; E=[(TE,XE)]; F=[(TD,XD)]; N=[(TR,XR)]; L=[(TL,XL)]; M=[(TM,XM)]; FS='src/fs/fs.c'; SY='src/sync/sync.c'
Q=[
('no-snapshot-is-asked',EX,'    if (!c.overlaps && off > EX_STEP) {\n','    if (!c.overlaps && off > EX_STEP && root_gen == 0) {\n',E+F),
('the-first-step-is-asked-too',EX,'    if (!c.overlaps && off > EX_STEP) {\n','    if (!c.overlaps) {\n',E),
('each-answer-is-forgotten',EX,'    e->ino = ino;\n    e->window = window;\n','    e->ino = 0;\n    e->window = window;\n',E),
('any-file-is-this-one',EX,'known = !anew && e->ino == ino && e->window == window &&','known = !anew && e->ino != 0 && e->window == window &&',E),
('any-window-is-this-one',EX,'known = !anew && e->ino == ino && e->window == window &&','known = !anew && e->ino == ino &&',E),
('any-tree-is-this-one',EX,'e->window == window &&\n                 memcmp(e->root, t->csum, sizeof e->root) == 0;','e->window == window;',E),
('the-tree-is-not-kept',EX,'    memcpy(e->root, t->csum, sizeof e->root);\n','',E),
('the-answer-is-kept-as-no',EX,'    e->found = c.found;\n','    e->found = c.found;\n    e->found.overlaps = false;\n',E),
('the-answer-is-kept-as-yes',EX,'    e->found = c.found;\n','    e->found = c.found;\n    e->found.overlaps = true;\n',E),
('the-first-answer-is-no',EX,'    *out = c.found;\n','    *out = c.found;\n    out->overlaps = false;\n',E+F),
('a-walk-that-failed-is-kept',EX,'    if (s == STM_OK) s = c.err;\n    if (s != STM_OK) return s;\n\n    must_lock','    if (s == STM_OK) s = c.err;\n\n    must_lock',E),
('a-lookup-without-memory-goes-on',EX,'off, false, &w);\n        if (s != STM_OK) return s;\n','off, false, &w);\n        (void)s;\n',E),
('damage-ends-the-walk',EX,'    if (!stm_dataset_status_is_damage(why)) return 1;\n    if (ex_offsets_of(','    if (why != STM_OK) return 1;\n    if (ex_offsets_of(',E),
('one-that-touches-overlaps',EX,'    c->found.overlaps = off < c->end;\n','    c->found.overlaps = off <= c->end;\n',E),
('an-end-without-its-beginning',EX,'    c->end = off + r.len;\n    return c->found.overlaps;\n','    c->end = r.len;\n    return c->found.overlaps;\n',E),
('goes-on-behind-the-first',EX,'    c->end = off + r.len;\n    return c->found.overlaps;\n','    c->end = off + r.len;\n    return 0;\n',E),
('its-own-window-alone',EX,'window ? (window - 1u) * EX_WINDOW : 0u','window * EX_WINDOW',E),
('the-window-before-alone',EX,'window * EX_WINDOW + (EX_WINDOW - 1u), lo, hi)','window * EX_WINDOW, lo, hi)',E),
('the-whole-file-is-walked',EX,'window ? (window - 1u) * EX_WINDOW : 0u,\n                                 window * EX_WINDOW + (EX_WINDOW - 1u), lo, hi)','0u, UINT64_MAX, lo, hi)',E),
('half-as-many-are-kept',EX,'#define EX_CAPTURED_KEPT 1024u','#define EX_CAPTURED_KEPT 512u',E),
('windows-anywhere',EX,'    h = ((h ^ ino) * UINT64_C(0x9E3779B97F4A7C15) >> 32) + window;\n','    h = (h ^ ino ^ window) * UINT64_C(0x9E3779B97F4A7C15) >> 32;\n',E),
('a-clone-is-made',FS,'            s = stm_sync_may_go_live(fs->sync, &origin, /*instead=*/false);\n','            s = STM_OK;\n',F),
('a-rollback-is-made',FS,'    s = eidx_view ? stm_sync_may_go_live(fs->sync, &entry, /*instead=*/true) : STM_OK;\n','    s = STM_OK;\n',F),
('a-rollback-is-asked-before-its-drain',FS,'                                     entry.root_csum, &view);\n','                                     entry.root_csum, &view);\n        if (s == STM_OK) s = stm_sync_may_go_live(fs->sync, &entry, true);\n#define stm_sync_may_go_live(a, b, c) STM_OK\n',F),
('a-rollback-frees-what-it-brings-back',FS,'    if (c->n_view != 0 && bsearch(&paddr, c->view, c->n_view, sizeof paddr, fs_rb_paddr_cmp))\n        return;\n','',F),
('a-commit-for-room-frees-what-comes-back',FS,'        .view = fs->going_live, .n_view = fs->n_going_live,\n','',F),
('a-chunks-names-are-not-kept',FS,'    if (keep != 0) {\n        stm_cas_record chunk;\n','    if (keep == UINT64_MAX) {\n        stm_cas_record chunk;\n',F),
('a-chunk-keeps-the-names-it-has',FS,'    if (s == STM_OK) s = fs_rollback_set_view_names(fs, &view.cold);\n','',F),
('a-chunk-gets-one-name-too-few',FS,'s == STM_OK && rc < m; rc++','s == STM_OK && rc + 1u < m; rc++',F),
('names-are-counted-one-by-one',FS,'        const size_t mid = lo + (hi - lo) / 2u;\n        const int c = fs_cold_cmp(','        const size_t mid = lo;\n        const int c = fs_cold_cmp(',F),
('names-behind-the-first-are-walked',FS,'    const uint64_t keep = fs_cold_bound(view, n_view, hash, true) - fs_cold_bound(view, n_view, hash, false);\n','    size_t lo_ = fs_cold_bound(view, n_view, hash, false); uint64_t keep = 0;\n    while (lo_ < n_view && memcmp(view[lo_].content_hash, hash, STM_CAS_HASH_LEN) == 0) { keep++; lo_++; }\n',F),
('names-behind-the-first-are-walked-and-counted',FS,'    const uint64_t keep = fs_cold_bound(view, n_view, hash, true) - fs_cold_bound(view, n_view, hash, false);\n','    size_t lo_ = fs_cold_bound(view, n_view, hash, false); uint64_t keep = 0;\n    while (lo_ < n_view && fs_cold_cmp(view, lo_, hash) == 0) { keep++; lo_++; }\n',F),
('what-goes-live-is-kept-behind-it',FS,'    fs->going_live = NULL;\n    fs->n_going_live = 0;\n','',F),
('its-chunks-are-kept-behind-it',FS,'    fs->going_live_cold = NULL;\n    fs->n_going_live_cold = 0;\n','',F),
('a-commit-for-room-takes-a-chunks-name',FS,'        .cold = fs->going_live_cold, .n_cold = fs->n_going_live_cold,\n','',F),
('the-lists-take-a-chunks-name',FS,'            .cold = view.cold.v, .n_cold = view.cold.n,\n','',F),
('the-old-tree-takes-a-chunks-name',FS,'1u, view->v, view->n);','1u, NULL, 0u);',F),
('a-rollback-frees-what-is-older',FS,'                entry.extent_txg, &view.data);\n','                0u, &view.data);\n',F),
('a-rollback-is-refused-for-what-it-takes-away',FS,'&entry, /*instead=*/true)','&entry, /*instead=*/false)',F),
('a-clone-stands-for-its-origin',FS,'&origin, /*instead=*/false)','&origin, /*instead=*/true)',F),
('a-chunk-is-not-asked',SY,'            s->extent_idx, view.asked, sync_name_chunks, s->cas_idx,\n            instead ? snap->dataset_id : 0u,\n','            s->extent_idx, view.asked, NULL, NULL,\n            instead ? snap->dataset_id : 0u,\n',F),
('every-device-is-asked',SY,'            s->extent_idx, view.asked, sync_name_chunks','            s->extent_idx, UINT64_MAX, sync_name_chunks',M),
('every-allocator-is-asked',SY,'        if (dev < 64u && (c->asked >> dev & 1u) == 0) continue;\n','',M),
('no-allocator-is-asked',SY,'        if (st == STM_ENOENT || (st == STM_OK && (rc == 0 || len < nblocks))) st = STM_ECORRUPT;\n','        if (st == STM_ENOENT) st = STM_OK;\n',L+F),
('a-block-on-its-way-out-is-held',SY,'        if (st == STM_ENOENT || (st == STM_OK && (rc == 0 || len < nblocks))) st = STM_ECORRUPT;\n','        if (st == STM_ENOENT || (st == STM_OK && (len < nblocks))) st = STM_ECORRUPT;\n',L),
('a-shorter-run-is-held',SY,'        if (st == STM_ENOENT || (st == STM_OK && (rc == 0 || len < nblocks))) st = STM_ECORRUPT;\n','        if (st == STM_ENOENT || (st == STM_OK && rc == 0)) st = STM_ECORRUPT;\n',F),
('a-run-as-long-is-not-held',SY,'        if (st == STM_ENOENT || (st == STM_OK && (rc == 0 || len < nblocks))) st = STM_ECORRUPT;\n','        if (st == STM_ENOENT || (st == STM_OK && (rc == 0 || len <= nblocks))) st = STM_ECORRUPT;\n',F),
('no-chunk-is-looked-up',SY,'        return st == STM_ENOENT || (st == STM_OK && chunk.refcount == 0) ? STM_ECORRUPT : st;\n','        (void)st;\n        return STM_OK;\n',F),
('a-chunk-without-a-name-is-there',SY,'(st == STM_OK && chunk.refcount == 0) ? STM_ECORRUPT','(st == STM_OK && c->n == SIZE_MAX) ? STM_ECORRUPT',F),
('no-list-is-asked',SY,'        st = stm_snapshot_index_each_block(s->snap_idx, sync_view_listed, &view);\n','        (void)sync_view_listed;\n',F),
('a-listed-block-is-anothers',SY,'    return since && c->v[lo - 1u].gen == born ? STM_OK : STM_ECORRUPT;\n','    return since && born == 0 ? STM_OK : STM_ECORRUPT;\n',F),
('a-listed-block-is-its-own',SY,'    return since && c->v[lo - 1u].gen == born ? STM_OK : STM_ECORRUPT;\n','    return born != 0 ? STM_OK : STM_ECORRUPT;\n',F),
('an-entry-is-asked-for-its-birth-alone',SY,'    return since && c->v[lo - 1u].gen == born ? STM_OK : STM_ECORRUPT;\n','    return c->v[lo - 1u].gen == born ? STM_OK : STM_ECORRUPT;\n',F),
('an-entry-since-is-any-writes',SY,'    return since && c->v[lo - 1u].gen == born ? STM_OK : STM_ECORRUPT;\n','    return since ? STM_OK : STM_ECORRUPT;\n',F),
('an-entry-of-any-dataset-is-since',SY,'since = dataset_id == c->of && died >= c->died;','since = died >= c->died;',F),
('an-entry-of-any-time-is-since',SY,'since = dataset_id == c->of && died >= c->died;','since = dataset_id == c->of;',F),
('a-rollback-asks-what-it-takes',SY,'    if (since && c->instead) return STM_OK;\n','',F),
('a-rollback-asks-no-list',SY,'    if (since && c->instead) return STM_OK;\n','    if (c->instead) return STM_OK;\n',F),
('only-a-runs-first-block-is-asked',SY,'paddr - c->v[lo - 1u].paddr >= c->v[lo - 1u].nblocks) return','paddr != c->v[lo - 1u].paddr) return',F),
('the-block-behind-a-run-is-its-own',SY,'paddr - c->v[lo - 1u].paddr >= c->v[lo - 1u].nblocks) return','paddr - c->v[lo - 1u].paddr > c->v[lo - 1u].nblocks) return',F),
('the-runs-are-not-sorted',SY,'        qsort(view.v, view.n, sizeof *view.v, sync_view_by_block);\n','        (void)sync_view_by_block;\n',F),
('a-run-is-looked-for-behind-its-block',SY,'        if (c->v[mid].paddr <= paddr) lo = mid + 1u;\n','        if (c->v[mid].paddr < paddr) lo = mid + 1u;\n',F),
('one-more-tree-is-compared-alone',EX,'    if (s == STM_OK) s = ex_validate_live_locked(idx, without, /*marks=*/false, &m);\n','',E+F),
('one-more-tree-marks-the-damaged',EX,'without, /*marks=*/false, &m)','without, /*marks=*/true, &m)',E),
('one-more-tree-goes-on-from-the-last',EX,'    ex_validate_settle(&m);             /*','    /*',E),
('the-one-that-goes-is-walked',EX,'        if (ds == without || (damaged && !marked)) continue;\n','        if (damaged && !marked) continue;\n',E+F),
('a-marked-one-is-not-walked',EX,'        if (ds == without || (damaged && !marked)) continue;\n','        if (ds == without || damaged) continue;\n',E+F),
('one-that-is-away-is-left-out',EX,'? why : STM_OK;\n    if (ms != STM_OK) return ms;\n    if (dc->m->now.ds == ds) {','? STM_OK : STM_OK;\n    if (ms != STM_OK) return ms;\n    if (dc->m->now.ds == ds) {',E),
('a-marked-one-that-is-away-ends-it',EX,'why == STM_EIO && !stm_dataset_index_damaged(dc->ds_idx, ds) ? why','why == STM_EIO ? why',E+F),
('every-damaged-one-ends-it',EX,'why == STM_EIO && !stm_dataset_index_damaged(dc->ds_idx, ds) ? why','!stm_dataset_index_damaged(dc->ds_idx, ds) ? why',E),
('one-more-tree-need-not-read',EX,'s = gc.err != STM_OK ? gc.err : m.err;','s = m.err;',E),
('one-more-tree-has-no-memory',EX,'s = gc.err != STM_OK ? gc.err : m.err;','s = gc.err;',E),
('one-more-tree-is-not-compared',EX,'        if (s == STM_OK) s = gc.err != STM_OK ? gc.err : m.err;\n    }\n    if (s == STM_OK) s = ex_validate_cross_records(&m, NULL);\n','        if (s == STM_OK) s = gc.err != STM_OK ? gc.err : m.err;\n    }\n',E+F),
('memory-for-a-node-is-damage',EX,'    if (!stm_dataset_status_is_damage(why)) return 1;\n    if (ex_offsets_of(','    if (ex_offsets_of(',E),
('a-record-that-does-not-decode-ends-the-walk',EX,'.last = off });\n        return 0;\n','.last = off });\n        return 1;\n',E),
('nobody-says-what-did-not-read',EX,'    c->partial = true;\n    if (c->n_unread','    if (c->n_unread',E),
('it-is-not-kept-what-did-not-read',EX,'    e->found = c.found;\n','    e->found = c.found;\n    e->found.partial = false;\n',E),
('the-first-is-not-told-what-did-not-read',EX,'    *out = c.found;\n','    *out = c.found;\n    out->n_unread = 0;\n',E),
('a-hole-is-a-hole',EX,'    if (s == STM_OK && !ex_covers(&c)) s = c.overlaps || off <= EX_STEP ? c.passed : c.near;\n','    if (s == STM_OK && !ex_covers(&c)) s = c.overlaps || off <= EX_STEP ? c.passed : STM_OK;\n',E),
('what-did-not-read-is-not-looked-for',EX,'!c.overlaps && ex_reads_again(&w, &c)) {','!c.overlaps && ex_reads_again(&w, &c) && root_gen == 0) {',E),
('no-hole-near-damage',EX,'    if (s == STM_OK && !ex_covers(&c)) s = c.overlaps || off <= EX_STEP ? c.passed : c.near;\n','    if (s == STM_OK && !ex_covers(&c)) s = c.passed;\n',E),
('only-what-is-behind-the-last-counts',EX,'    if (s == STM_OK && !ex_covers(&c)) s = c.overlaps || off <= EX_STEP ? c.passed : c.near;\n','    if (s == STM_OK && !ex_covers(&c)) s = c.near;\n',E),
('a-files-beginning-says-it-all',EX,'    if (s == STM_OK && !ex_covers(&c)) s = c.overlaps || off <= EX_STEP ? c.passed : c.near;\n','    if (s == STM_OK && !ex_covers(&c)) s = c.overlaps ? c.passed : c.near;\n',E),
('damage-before-the-last-is-behind-it',EX,'    if (off > c->near_to) c->near = STM_OK;\n','',E),
('damage-beats-what-covers',EX,'    if (s == STM_OK && !ex_covers(&c)) s = c.overlaps || off <= EX_STEP ? c.passed : c.near;\n','    if (s == STM_OK) s = c.overlaps || off <= EX_STEP ? c.passed : c.near;\n',E),
('damage-is-in-the-lookups-way',EX,'    c.over = true;\n','    c.over = c.overlaps;\n',E),
('nobody-vouches-and-it-is-a-hole',EX,'    if (s == STM_OK && !ex_covers(&c)) s = c.overlaps || off <= EX_STEP ? c.passed : c.near;\n','',E),
('a-record-is-in-the-lookups-way',EX,'    if (!c->over) return 1;\n','    if (c->err != STM_OK) return 1;\n',E),
('every-lookup-passes-over-a-record',EX,'    if (!c->over) return 1;\n','',E),
('a-lookup-passes-over-want-of-memory',EX,'    if (!stm_dataset_status_is_damage(why)) return 1;\n    uint64_t first = 0,','    uint64_t first = 0,',E),
('a-node-behind-the-offset-is-in-its-way',EX,'    if (at.first > c->off) {\n','    if (at.first == UINT64_MAX) {\n',E),
('the-next-record-is-not-in-the-node',EX,'        if (at.first < c->next) c->next = at.first;\n','',E),
('a-later-record-is-the-next',EX,'        if (off < c->next) c->next = off;\n','        c->next = off;\n',E),
('a-node-has-the-next-ones-first',EX,'out->last = off - 1u;','out->last = off;',E),
('an-old-answer-is-believed',EX,'known = stm_mono_ns() - e->at < ex_again_ns();','known = true;',E),
('a-partial-answer-is-never-believed',EX,'known = stm_mono_ns() - e->at < ex_again_ns();','known = false;',E),
('a-scan-over-damage-says-that-it-reads',EX,'c->met && c->passed == STM_OK && i < w->n_unread','c->met && i < w->n_unread',E),
('a-scan-says-it-of-any-place',EX,'w->unread[i].first <= c->last.off && c->first <= w->unread[i].last','w->unread[i].first <= c->last.off',E),
('the-leaves-of-the-lists-go-at-the-end',SN,'        if (k % 64u == 0u) stm_dead_tree_forget_leaves(&idx->dead);\n','',P),
('the-last-leaves-of-the-lists-stay',SN,'    stm_dead_tree_forget_leaves(&idx->dead);    /* the lists may be long */\n','',P),
('a-send-loses-the-long-one',SE,'    if (e->ino == cc->ino && e->off < cc->end) {','    if (cc->ino == UINT64_MAX) {',F),
('a-send-with-two-files-is-refused',SE,'    if (e->ino == cc->ino && e->off < cc->end) {','    if (e->off < cc->end) {',F),
('a-send-compares-what-it-sends',SE,'    cc->ino = e->ino;\n    cc->end = e->off + e->len;\n','    if (e->link_gen > h->gen_min_excl) { cc->ino = e->ino; cc->end = e->off + e->len; }\n',F),
('a-send-compares-hot-ones',SE,'    cc->ino = e->ino;\n    cc->end = e->off + e->len;\n','    if (e->kind == STM_EXTENT_KIND_HOT) { cc->ino = e->ino; cc->end = e->off + e->len; }\n',F),
('a-receiver-drops-the-long-one',RE,'    if (ino < h->last_ino || (ino == h->last_ino && off < h->last_end))\n','    if (ino < h->last_ino)\n',N),
('a-receiver-goes-back-to-a-file',RE,'    if (ino < h->last_ino || (ino == h->last_ino && off < h->last_end))\n','    if (ino == h->last_ino && off < h->last_end)\n',N),
('a-receiver-asks-hot-ones',RE,'    if (ino < h->last_ino || (ino == h->last_ino && off < h->last_end))\n','    if ((flags & STM_SEND_FLAG_COLD) == 0u && (ino < h->last_ino || (ino == h->last_ino && off < h->last_end)))\n',N),
('a-receiver-forgets-a-cold-one',RE,'    h->last_ino = ino;\n    h->last_end = off + len;\n','    if (!is_cold) { h->last_ino = ino; h->last_end = off + len; }\n',N),
('a-receiver-wants-one-file',RE,'    if (ino < h->last_ino || (ino == h->last_ino && off < h->last_end))\n','    if (ino < h->last_ino || off < h->last_end)\n',N),
('a-receiver-wants-a-gap',RE,'(ino == h->last_ino && off < h->last_end)','(ino == h->last_ino && off <= h->last_end)',N),
('the-nodes-are-given-for-blocks',SN,'stm_dead_tree_read_kind(&idx->dead, STM_DEAD_BLOCK,','stm_dead_tree_read_kind(&idx->dead, STM_DEAD_NODE,',P),
('an-answer-ends-nothing',SN,'            st = fn(ctx, batch[i].dataset_id, batch[i].paddr, batch[i].born, batch[i].died);\n','            (void)fn(ctx, batch[i].dataset_id, batch[i].paddr, batch[i].born, batch[i].died);\n',P),
('born-and-died-change-places',SN,'batch[i].paddr, batch[i].born, batch[i].died);\n','batch[i].paddr, batch[i].died, batch[i].born);\n',P),
('the-next-kind-is-read-too',DT,'{ (uint8_t)(kind + 1u) }','{ (uint8_t)(kind + 2u) }',P),
('a-device-that-is-away-is-damage',DT,'    if (why != STM_ECORRUPT) return 1;\n    if (r->passed) {\n','    if (r->passed) {\n',P),
('a-receiver-forgets-the-end',RE,'    h->last_end = off + len;\n','    h->last_end = off;\n',N),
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
C=[('control-%s-%s'%(os.path.basename(f)[:-2],p),f,None,None,[(p,T)]) for f,p,T in ((EX,TE,XE),(EX,TD,XD),(SE,TD,XD),(RE,TR,XR),(FS,TD,XD),(SY,TD,XD),(SY,TL,XL),(SY,TM,XM),(SN,TP,XP),(DT,TP,XP))]
if want: Q=[q for q in Q if q[0] in want]; C=[c for c in C if any(c[1]==q[1] and set(p for p,_ in c[4])&set(p for p,_ in q[4]) for q in Q)]
bad=0; t0=time.time()
with cf.ThreadPoolExecutor(4) as ex:
    for n,red,say in ex.map(one,C):
        good=not red and say.startswith('0 of') and not say.startswith('0 of 0'); bad+=not good; print('%-7s %-36s %s'%('ok' if good else 'BAD',n,say),flush=True); good or tail(n)
    print('controls done %.0f s'%(time.time()-t0),flush=True)
    for n,red,say in ex.map(one,Q):
        bad+=not red; print('%-7s %-36s %s'%('ok' if red else 'MISSED',n,say),flush=True); red or tail(n)
print('END%s %d faults, %d controls, %d not as wanted, %.0f s'%(' part '+part if part else '',len(Q),len(C),bad,time.time()-t0)); sys.exit(bad!=0)
