# eq-mut.py TREE [NAME...]: (eq)'s variants, each against the tests that should see it, then the whole programs
import os, re, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mdrive
Y, M, X, H = 'src/sync/sync.c', 'src/sb/mount.c', 'src/block/posix.c', 'include/stratum/super.h'
CUT = ('test_sync_multi', 'no_two_power_losses')
def sm(n): return ('test_sync_multi', n)
def sb(n): return ('test_sb', n)
B, A, H2 = 'src/block/bdev.c', 'src/alloc/alloc.c', 'src/btree_store/tree_home.c'
def bd(n): return ('test_bdev', n)
def th(n): return ('test_tree_home', n)
V = [
 ('other_half_uncounted', Y, 'return w != STM_OK ? w : rest;', '(void)rest;\n    return w;', [sm('a_half_of_a_reservation')]),
 ('other_half_after_a_failed_first', Y, 's->have_res_ub && s->res_begun[i])', 's->have_res_ub)', [sm('a_half_of_a_reservation')]),
 ('the_open_trusts_the_cache', Y, '    sync_read_the_medium(pick_bdev, n);\n', '', [sm('an_open_judges_the_medium')]),
 ('other_writes_every_copy', M, 'other ? (uint8_t)(every & ~*half) : *half);', 'other ? every : *half);', [sb('sb_ub_write_half_keeps')]),
 ('first_half_unflushed', M, '        stm_status f = stm_bdev_fsync(d);\n        if (s == STM_OK) s = f;\n    }\n    return s != STM_OK ? s : sb_device_short(d);', '        stm_status f = other ? stm_bdev_fsync(d) : STM_OK;\n        if (s == STM_OK) s = f;\n    }\n    return s != STM_OK ? s : sb_device_short(d);', [sb('sb_ub_level_copies_writes'), CUT]),
 ('nothing_dropped', X, '    (void)posix_fadvise(((posix_bdev *)base)->fd, 0, 0, POSIX_FADV_DONTNEED);\n', '    (void)base;\n', [('test_bdev', 'bdev_drop_cached')]),
 ('half_chosen_anew', Y, 'if (!s->have_res_ub || s->res_ub_gen != reservation_gen) {\n            memset(s->res_half', '{\n            memset(s->res_half', [sm('a_retried_reservation')]),
 ('the_scan_trusts_the_cache', Y, '    if (devs && ndevs <= STM_POOL_DEVICES_MAX) sync_read_the_medium(devs, ndevs);\n', '', [sm('an_open_judges_the_medium')]),
 ('the_bootstrap_trusts_the_cache', 'src/bootstrap/pool.c', '    stm_bdev_settle(d);\n', '', [sm('an_open_judges_the_medium')]),
 ('the_mount_trusts_the_cache', 'src/fs/fs.c', '        stm_bdev_settle(d);\n', '', [('test_fs', 'a_mount_reads_nothing')]),
 ('settle_does_not_flush', B, '    if (do_fsync(d) != STM_OK) {\n        stm_status again = do_fsync(d);\n        (void)again;\n    }\n', '', [bd('settle_flushes'), sm('an_open_judges_the_medium')]),
 ('settle_flushes_once', B, '        stm_status again = do_fsync(d);\n        (void)again;\n', '', [bd('settle_flushes')]),
 ('settle_does_not_drop', B, '    stm_bdev_flush_loss_known(d);\n    stm_bdev_drop_cached(d);\n', '    stm_bdev_flush_loss_known(d);\n', [bd('settle_flushes'), sm('an_open_judges_the_medium')]),
 ('settle_leaves_the_loss', B, '    stm_bdev_flush_loss_known(d);\n    stm_bdev_drop_cached(d);\n', '    stm_bdev_drop_cached(d);\n', [bd('settle_flushes')]),
 ('settled_for_good', B, '        atomic_store_explicit(&d->settled, false, memory_order_relaxed);', '        (void)d;', [bd('settle_flushes')]),
 ('settled_never', B, '    atomic_store_explicit(&d->settled, true, memory_order_relaxed);\n', '', [bd('settle_flushes')]),
 ('half_at_one_end', M, 'order[STM_UB_COPIES] = { 0, 2, 1, 3 };', 'order[STM_UB_COPIES] = { 0, 1, 2, 3 };', [sb('sb_ub_write_half_chooses'), sb('sb_ub_write_half_keeps')]),
 ('torn_after_the_lacking', M, 'rank[li] = sb_copy_settles(d, li, slot_idx) ? LACKS : UNSETTLED;', 'rank[li] = sb_copy_settles(d, li, slot_idx) ? LACKS : LACKS + 0;', [sb('sb_ub_write_half_chooses'), sb('sb_a_level_cut')]),
 ('holders_beside_the_lacking', M, ' && (r != HOLDS || n == 0); r++)', '; r++)', [sb('sb_ub_write_half_chooses'), sb('sb_ub_level_copies_writes')]),
 ('barrier_answers_for_the_loss', B, 'if (s == STM_OK && atomic_load_explicit(&d->flush_lost, memory_order_relaxed))', 'if (atomic_exchange_explicit(&d->flush_lost, false, memory_order_relaxed) && s == STM_OK)', [bd('is_not_forgotten'), sm('before_a_commit_fails_it')]),
 ('join_keeps_the_loss', M, '    stm_bdev_flush_loss_known(d);\n    uint64_t layout', '    uint64_t layout', [sb('join_device_failing')]),
 ('rejoin_keeps_the_loss', 'src/pool/pool.c', '    stm_bdev_flush_loss_known(slot->bdev);\n', '', [sm('before_a_commit_fails_it')]),
 ('confirmed_half_kept_for_good', Y, '            memset(s->res_on_medium, 0, sizeof s->res_on_medium);\n', '', [sm('flushes_a_device_twice'), sm('a_retried_reservation')]),
 ('barrier_not_noted', Y, '            if (s->res_begun[i]) s->res_on_medium[i] = true;\n', '', [sm('a_retry_leaves_a_half')]),
 ('failed_flush_forgotten', B, '        atomic_store_explicit(&d->flush_lost, true, memory_order_relaxed);\n', '', [bd('is_not_forgotten'), sm('before_a_commit_fails_it')]),
 # an open's order and its halves
 ('claim_whole', Y, 'cw = write_ub_to_all_devices(s2, &claim_prototype, slot,\n                                         SYNC_UB_OPEN);', 'cw = write_ub_to_all_devices(s2, &claim_prototype, slot,\n                                         SYNC_UB_FINAL);', [sm('a_claim_is_written_in_halves')]),
 ('level_whole', Y, 'stm_sb_ring_slot_for_gen(auth_gen),\n                                     SYNC_UB_OPEN);', 'stm_sb_ring_slot_for_gen(auth_gen),\n                                     SYNC_UB_FINAL);', [sm('a_level_never_risks')]),
 ('open_whole_in_order', Y, 'stm_status w = how == SYNC_UB_FINAL ? stm_sb', 'stm_status w = (how == SYNC_UB_FINAL || how == SYNC_UB_OPEN) ? stm_sb', [CUT]),
 ('open_in_slot_order', Y, 'class_of[i] = stm_sb_ub_slot_class(d, &ub);', 'class_of[i] = STM_UB_SLOT_CLEAR; (void)ub;', [sm('an_open_writes_first'), CUT]),
 ('open_order_cut_only', Y, 'class_of[i] = stm_sb_ub_slot_class(d, &ub);', 'class_of[i] = STM_UB_SLOT_CLEAR; (void)ub;', [CUT]),
 ('open_order_backwards', Y, 'for (int c = 0; c < STM_UB_SLOT_CLASSES; c++)', 'for (int c = STM_UB_SLOT_CLASSES; c-- > 0;)', [CUT]),
 ('class_without_a_rival', M, 'memcmp(mine, its, sizeof mine) != 0)\n            return STM_UB_SLOT_RIVAL;', 'memcmp(mine, its, sizeof mine) != 0 && li > STM_UB_COPIES)\n            return STM_UB_SLOT_RIVAL;', [CUT]),
 ('class_without_may_hide', M, '== STM_EIO ? STM_UB_SLOT_MAY_HIDE', '== STM_EIO ? STM_UB_SLOT_CLEAR', [sm('an_open_writes_first')]),
 ('class_of_the_first_copy', M, 'for (uint32_t li = 0; ok && li < STM_UB_COPIES; li++)\n        if (sb_copy_read', 'for (uint32_t li = 0; ok && li < 1; li++)\n        if (sb_copy_read', [sb('slot_class_of_every_state')]),
 ('class_of_any_gen', M, '            stm_load_le64(was.ub_gen) == gen &&\n            stm_ub_encode(&was, its', '            stm_ub_encode(&was, its', [sb('slot_class_of_every_state')]),
 ('class_by_the_prototype', Y, 'class_of[i] = stm_sb_ub_slot_class(d, &ub);', 'class_of[i] = stm_sb_ub_slot_class(d, prototype_ub);', [sm('an_open_writes_first')]),
 # a reservation's halves, a change's finals
 ('reservation_whole', Y, ': stm_sb_ub_write_half(d, slot, &ub, &s->res_half[i], false);', ': stm_sb_ub_write_copies(d, slot, &ub);', [CUT, sm('flushes_a_device_twice')]),
 ('other_half_unwritten', Y, 's->have_res_ub && s->res_begun[i])', 's->have_res_ub && s->res_begun[i] && false)', [sm('flushes_a_device_twice')]),
 ('other_half_of_another_device', Y, 'sync_ub_of(s, &s->res_ub, i, &res);', 'res = s->res_ub;', [sm('flushes_a_device_twice')]),
 ('change_final_whole', Y, 'final ? SYNC_UB_CHANGE_FINAL : SYNC_UB_RESERVE', 'final ? SYNC_UB_FINAL : SYNC_UB_RESERVE', [sm('a_roster_change_writes_its_finals')]),
 ('leaver_final_whole', Y, 'stm_status sw = sync_write_ub_one(s, s->leaver_bdev, ch->slot,\n                                          prototype_ub, slot, final);', 'stm_status sw = sync_put_copies(s, s->leaver_bdev, ch->slot, prototype_ub, slot, final ? SYNC_UB_FINAL : SYNC_UB_RESERVE);', [sm('a_roster_change_writes_its_finals')]),
 ('final_in_halves', Y, ': write_ub_to_all_devices(s, &fin_prototype, fin_slot, SYNC_UB_FINAL);', ': write_ub_to_all_devices(s, &fin_prototype, fin_slot, SYNC_UB_CHANGE_FINAL);', [sm('flushes_a_device_twice')]),
 ('set_chosen_twice', M, 'if (s == STM_OK && *half == 0)', 'if (s == STM_OK && !other)', [sb('sb_ub_write_half_keeps'), sm('a_retried_reservation')]),
 ('half_of_the_last_gen', Y, '            memset(s->res_half, 0, sizeof s->res_half);\n', '', [sm('a_half_is_chosen_for_each')]),
 ('retry_rewrites_the_half', Y, 'stm_status w = s->res_on_medium[i]\n', 'stm_status w = s->res_on_medium[i] && false\n', [sm('a_retry_leaves_a_half')]),
 ('confirmed_half_asks_no_barrier', Y, '        stm_status f = stm_bdev_fsync(d);\n        if (w == STM_OK) w = f;\n        s->res_begun', '        stm_status f = s->res_on_medium[i] ? STM_OK : stm_bdev_fsync(d);\n        if (w == STM_OK) w = f;\n        s->res_begun', [sm('a_retry_leaves_a_half')]),
 ('failed_half_asks_no_barrier', Y, '        stm_status f = stm_bdev_fsync(d);\n        if (w == STM_OK) w = f;\n        s->res_begun', '        stm_status f = w != STM_OK ? w : stm_bdev_fsync(d);\n        if (w == STM_OK) w = f;\n        s->res_begun', [sm('a_half_of_a_reservation')]),
 ('half_confirmed_before_the_barrier', Y, '        s->res_begun[i] = w == STM_OK;\n', '        s->res_begun[i] = w == STM_OK;\n        s->res_on_medium[i] = w == STM_OK;\n', [sm('a_retried_reservation')]),
 ('level_goes_on_after_a_failed_half', M, 'for (int other = 0; other < 2 && s == STM_OK; other++) {\n        s = stm_sb_ub_write_half(d, slot_idx, ub, &half, other != 0);', 'for (int other = 0; other < 2 && (s == STM_OK || other); other++) {\n        stm_status w = stm_sb_ub_write_half(d, slot_idx, ub, &half, other != 0);\n        if (s == STM_OK) s = w;', [sb('level_copies_stops')]),
 ('choice_of_any_ring_slot', M, ' &&\n                 stm_sb_ring_slot_for_gen(stm_load_le64(was.ub_gen)) == slot_idx)', ')', [sb('sb_ub_write_half_chooses')]),
 # what a failed flush lost
 ('failed_flush_keeps_the_cache', B, '    atomic_store_explicit(&d->settled, false, memory_order_relaxed);\n    stm_bdev_drop_cached(d);\n    return s;', '    atomic_store_explicit(&d->settled, false, memory_order_relaxed);\n    return s;', [bd('is_not_forgotten')]),
 ('failed_flush_stays_settled', B, '    atomic_store_explicit(&d->settled, false, memory_order_relaxed);\n    stm_bdev_drop_cached(d);\n    return s;', '    stm_bdev_drop_cached(d);\n    return s;', [bd('settle_flushes')]),
 ('vouched_counted_as_data', B, '    if (vouched) return d->ops->write(d, offset, buf, len);\n', '    (void)vouched;\n', [bd('is_not_forgotten'), sm('before_a_commit_fails_it')]),
 ('copies_not_vouched', M, 'w = stm_bdev_write_vouched(d, byte_offset, buf, sizeof buf);', 'w = stm_bdev_write(d, byte_offset, buf, sizeof buf);', [sm('before_a_commit_fails_it')]),
 ('halves_not_vouched', M, 'w = stm_bdev_write_vouched(d, off, buf, STM_UB_SIZE);', 'w = stm_bdev_write(d, off, buf, STM_UB_SIZE);', [sm('before_a_commit_fails_it')]),
 ('losses_not_counted', B, '        atomic_fetch_add_explicit(&d->flush_losses, 1, memory_order_relaxed);\n', '', [sm('named_with_a_tree')]),
 ('any_failed_flush_loses', B, 'if (atomic_load_explicit(&d->data_begun, memory_order_acquire) != f.safe) {', 'if (f.safe != UINT64_MAX) {', [bd('is_not_forgotten')]),
 ('data_being_written_is_safe', B, 'f.then = ended == begun ? begun : f.safe;', 'f.then = begun; (void)ended;', [bd('is_not_forgotten')]),
 ('answered_for_and_still_in_flight', B, '    data_is_safe(d, atomic_load_explicit(&d->data_begun, memory_order_acquire));\n    atomic_store_explicit(&d->flush_lost, false', '    atomic_store_explicit(&d->flush_lost, false', [bd('is_not_forgotten')]),
 ('pending_alone_meets_the_loss', B, 'if (s == STM_OK && atomic_load_explicit(&d->flush_lost', 'if (s == STM_OK && pending && atomic_load_explicit(&d->flush_lost', [bd('is_not_forgotten')]),
 ('discard_leaves_it_settled', B, '    unsettle(d);\n    if (!d->ops->discard)', '    if (!d->ops->discard)', [bd('settle_flushes')]),
 ('resize_leaves_it_settled', B, '    unsettle(d);\n    if (!d->ops->resize)', '    if (!d->ops->resize)', [bd('settle_flushes')]),
 ('submit_leaves_it_settled', B, '    unsettle(d);\n    if (!span_fits(d, offset, len)) return STM_EINVAL;\n    /* Its end', '    if (!span_fits(d, offset, len)) return STM_EINVAL;\n    /* Its end', [bd('settle_flushes')]),
 ('submit_is_no_data', B, '    atomic_fetch_add_explicit(&d->data_begun, 1, memory_order_acq_rel);\n    return d->ops->submit_write', '    return d->ops->submit_write', [bd('is_not_forgotten')]),
 # the tree a device is named with
 ('tree_kept_for_the_left_out', A, '(left_out || stm_bdev_flush_losses(a->bdev) != a->tree_losses)', '((left_out && false) || stm_bdev_flush_losses(a->bdev) != a->tree_losses)', [sm('named_with_a_tree')]),
 ('tree_kept_after_a_loss', A, '(left_out || stm_bdev_flush_losses(a->bdev) != a->tree_losses)', '(left_out)', [sm('named_with_a_tree')]),
 ('tree_never_confirmed', Y, '            if (i < STM_POOL_DEVICES_MAX) stm_alloc_tree_confirmed(s->allocs[i]);\n', '', [sm('named_with_a_tree')]),
 ('tree_confirmed_before_the_barrier', Y, '            stm_status bs = stm_bdev_barrier_defer_end(bd);', '            if (i < STM_POOL_DEVICES_MAX) stm_alloc_tree_confirmed(s->allocs[i]);\n            stm_status bs = stm_bdev_barrier_defer_end(bd);', [sm('named_with_a_tree')]),
 ('unconfirmed_tree_kept', A, 'if (a->tree_sure || a->current_tree_root == 0) {', 'if (a->tree_sure || a->current_tree_root != UINT64_MAX) {', [sm('named_with_a_tree')]),
 ('loaded_tree_unsure', A, '    a->tree_sure = true;\n    /* A loaded tree', '    /* A loaded tree', [th('alloc1_undone_commit')]),
 ('undone_tree_clean', A, '            a->tree_dirty = true;\n        }\n    }\n    alloc_unlock(a);\n    return s;\n}\n\n/* ====', '        }\n    }\n    alloc_unlock(a);\n    return s;\n}\n\n/* ====', [th('alloc1_undone_commit')]),
 ('undone_tree_keeps_its_nodes', A, '            stm_tree_home_back(&a->home);\n', '', [th('alloc1_undone_commit')]),
 ('nodes_back_yet_free', H2, '    h->kept.n = 0;\n    nodes_unfree(h);\n', '    h->kept.n = 0;\n', [th('alloc1_undone_commit')]),
 ('left_out_without_a_tree_is_named', Y, '        if (faulted && ti_paddr == 0) { ', '        if (faulted && ti_paddr == 0 && ti_csum[0] != ti_csum[0]) { ', [sm('named_with_a_tree')]),
 ('left_out_tree_is_committed', Y, 'if (s_alloc == STM_OK && !faulted)', 'if (s_alloc == STM_OK)', [sm('named_with_a_tree')]),
]
T = sys.argv[1]; only = sys.argv[2:]; bad = 0
K, OF = (int(x) for x in os.environ.get('SHARD', '0/1').split('/'))          # every OF-th variant from the K-th
V = V[K::OF]
if os.environ.get('URING'):        # a build with STM_ENABLE_IOURING, whose test_bdev opens that backend
    V = [('uring_drops_nothing', 'src/block/iouring.c', '    (void)posix_fadvise(((iouring_bdev *)base)->fd, 0, 0, POSIX_FADV_DONTNEED);\n', '    (void)base;\n', [bd('bdev_drop_cached')])]
S = ['test_sb', 'test_bdev', 'test_tree_home', 'test_sync_multi', 'test_fs']
def full(prog, part):          # STM_TEST_ONLY takes a whole name: the one test of `prog` whose name has `part`
    hit = [n for n in re.findall(r'^STM_TEST\((\w+)\)', open(T + '/tests/' + prog + '.c').read(), re.M) if part in n]
    if len(hit) != 1: sys.exit('%s in %s: %d tests' % (part, prog, len(hit)))
    return hit[0]
V = [(n, f, o, w, [(p, full(p, t)) for p, t in ts]) for n, f, o, w, ts in V]
def build(): return subprocess.run(['cmake', '--build', T + '/build', '--target'] + S + ['-j%s' % os.environ.get('JOBS', '3')], capture_output=True, text=True)
b = build(); print('BASELINE BUILT rc=%d' % b.returncode, flush=True)
if b.returncode: print(b.stdout[-1500:]); sys.exit(1)
for prog, t in sorted({x for v in V if not only or v[0] in only for x in v[4]}):
    hit = mdrive.run(T, prog, t, limit=600)
    if hit: print('BASELINE RED', prog, t, hit, flush=True); sys.exit(1)
print('BASELINE green, %d variants' % len(V), flush=True)
for name, f, old, new, tests in V:
    if only and name not in only: continue
    p = T + '/' + f; s = open(p).read(); t0 = time.time()
    if s.count(old) != 1: print('VARIANT %-32s NOT APPLIED: %d places' % (name, s.count(old)), flush=True); bad += 1; continue
    open(p, 'w').write(s.replace(old, new))
    try:
        b = build()
        if b.returncode: print('VARIANT %-32s DOES NOT BUILD %s' % (name, [l for l in b.stdout.split('\n') if 'error' in l][:2]), flush=True); bad += 1; continue
        by, green = [], []
        for prog, t in tests:
            hit = mdrive.run(T, prog, t, limit=300)
            (by if hit else green).append(t)
        how = 'targeted'
        if not by:
            how = 'whole programs'
            for prog in S: by += mdrive.run(T, prog, limit=900)
        bad += not by
        print('VARIANT %-32s %s (%s, %.0f s): %s%s' % (name, 'red' if by else 'SURVIVED', how, time.time() - t0, ', '.join(by)[:200], ' -- GREEN: ' + ', '.join(green) if green else ''), flush=True)
    finally: open(p, 'w').write(s)
build(); print('END eq-mut, %d to look at' % bad, flush=True)
