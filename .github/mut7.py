# mut7.py SYNC_C NAME: one fault of (ex) WIP 40 (review ex r4) planted
import sys
p,m=sys.argv[1:3]; s=open(p).read()
def r(a,b):
    global s
    assert s.count(a)==1,(m,s.count(a),a[:70]); s=s.replace(a,b)
if m=='pairwhole': r("return stm_pool_device_count(s->pool) > 1u || stm_pool_beside_count(s->pool) > 0u","return stm_pool_live_device_count(s->pool) > sync_quorum_n(s)")
elif m=='besidewhole': r(" || stm_pool_beside_count(s->pool) > 0u","")
elif m=='oneabove': r("(live > 1 || (far && far->newest > newest_max));","live > 1;")
elif m=='shownname': r("    w->by_slots = true;\n","    return STM_OK;\n")
elif m=='nobelow': r("bool named = w->by_slots && !w->below;","bool named = false;")
elif m=='hidname': r("            named = gr == STM_OK && sync_ub_picks_as(&u, &t->r, dev);","            named = gr == STM_OK ? sync_ub_picks_as(&u, &t->r, dev) : gr != STM_ENOENT && sync_ub_picks_as(&w->best[k].ub, &t->r, dev);"); r("    if (ss != STM_OK || stood) return ss;","    if (ss != STM_OK) return ss;")
elif m=='nottried': r("            w->tried[w->ntried++].r = r;\n        }\n    }\n    return STM_OK;","        }\n    }\n    return STM_OK;")
elif m=='anyfinal': r("    if (ss != STM_OK || stood) return ss;","    if (ss != STM_OK) return ss;")
elif m=='settlefirst': r("if (settled) stm_bdev_settle(d);","stm_bdev_settle(d);")
elif m=='askonce': r(" ||\n                 (!settled && stm_sb_identity_read(d, &id) == STM_OK);",";")
elif m=='nobound': r("i < stm_pool_beside_count(p) &&\n                       slots + nout < STM_POOL_DEVICES_MAX; i++)","i < stm_pool_beside_count(p); i++)")
else: raise SystemExit('?')
open(p,'w').write(s)
