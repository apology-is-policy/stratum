#!/usr/bin/env python3
"""Planted faults of the pool's cipher (img 14, vote 215), in a private copy.
vmut.py WORKDIR [NAME...]; vmut.py check: the anchors only. Suites stop at the first that sees the fault."""
import os,subprocess,sys,time
I=os.environ['TREE']
K='src/crypto/seal.c'; C='src/btree_store/crypt.c'; Y='src/sync/sync.c'; X='src/extent/extent.c'; AE='src/crypto/aead.c'; N='src/send_recv/send.c'; BH='include/stratum/btree_store.h'; F='src/fs/fs.c'
AL='src/alloc/alloc.c'; AR='src/alloc_roots/alloc_roots.c'; CI='src/cas/cas_index.c'; DS='src/dataset/dataset.c'; RL='src/repair_log/repair_log.c'; SN='src/snapshot/snapshot.c'; CT='src/ctl/synfs.c'
XS='src/crypto/aead_xchacha20_siv.c'; DB='src/dirty_buffer/dirty_buffer.c'
FILES=(K,C,Y,X,AE,N,BH,F,AL,AR,CI,DS,RL,SN,CT,XS,DB)
AUTO='stm_aead_autodetect()'
M={
'unchanged':[],
# the one door
'siv-key-is-the-key-twice':[(K,"    return stm_hkdf_sha256_expand(key, (const uint8_t *)label, sizeof label - 1,\n                                  out, STM_AEAD_KEY_LEN_XCHACHA20_SIV);","    (void)label; memcpy(out, key, 32); memcpy(out + 32, key, 32); return STM_OK;",1)],
'another-label':[(K,"stratum-seal-xchacha20-siv-v1","stratum-seal-xchacha20-siv-v2",1)],
'tag-goes-first':[(K,"pt, pt_len, out,\n                                   (uint8_t *)out + pt_len);","pt, pt_len, (uint8_t *)out + 16,\n                                   out);",1),(K,"ad, ad_len, sealed, len,\n                                   (const uint8_t *)sealed + len, pt);","ad, ad_len, (const uint8_t *)sealed + 16, len,\n                                   sealed, pt);",1)],
'seal-says-the-long-tag':[(K,"*out_len = pt_len + STM_AEAD_TAG_LEN_XCHACHA20_SIV;","*out_len = pt_len + STM_AEAD_TAG_LEN_AEGIS256;",1)],
'seal-asks-the-machine':[(K,"    if (mode != STM_AEAD_XCHACHA20_SIV)\n        return stm_aead_encrypt(mode,","    mode = stm_aead_autodetect();\n    if (mode != STM_AEAD_XCHACHA20_SIV)\n        return stm_aead_encrypt(mode,",1),(K,"    if (mode != STM_AEAD_XCHACHA20_SIV)\n        return stm_aead_decrypt(mode,","    mode = stm_aead_autodetect();\n    if (mode != STM_AEAD_XCHACHA20_SIV)\n        return stm_aead_decrypt(mode,",1)],
'a-short-seal-is-opened':[(K,"    if (sealed_len < STM_AEAD_TAG_LEN_XCHACHA20_SIV) return STM_EINVAL;\n","    if (sealed_len < STM_AEAD_TAG_LEN_XCHACHA20_SIV) return STM_OK;\n",1)],
# names
'by-name-takes-the-first':[(AE,"if (strcmp(name, stm_aead_name(modes[i])) == 0) return modes[i];","if (strcmp(name, stm_aead_name(modes[i])) == 0) return modes[0];",1)],
'a-prefix-is-a-name':[(AE,"if (strcmp(name, stm_aead_name(modes[i])) == 0)","if (strncmp(name, stm_aead_name(modes[i]), 5) == 0)",1)],
# a node
'spare-bytes-not-cleared':[(C,"    memset(buf + out_len, 0, node_size - out_len);\n","",1)],
'spare-bytes-not-read':[(C,"        if (buf[i] != 0) return STM_EBADTAG;\n","        (void)buf[i];\n",1)],
'a-key-without-a-cipher':[(BH,"cx->metadata_key && stm_aead_tag_len(cx->mode) != 0;","cx->metadata_key;",1)],
'plain-whatever-the-key':[(BH,"(cx && cx->plain && !cx->metadata_key && cx->mode == STM_AEAD_INVALID);","(cx && cx->plain);",1)],
# the uberblock
'label-forgets-the-cipher':[(Y,"    out->ub_cipher = (uint8_t)s->cipher;\n","",1)],
'none-is-this-machines':[(Y,"    const stm_aead_mode cipher = (stm_aead_mode)ub.ub_cipher;","    const stm_aead_mode cipher = ub.ub_cipher ? (stm_aead_mode)ub.ub_cipher : stm_aead_autodetect();",1)],
'a-later-builds-is-corrupt':[(Y,"cipher == STM_AEAD_INVALID ? STM_ECORRUPT : STM_ENOTSUPPORTED;","STM_ECORRUPT;",1)],
'open-asks-the-machine':[(Y,"    s2->cipher     = cipher;","    s2->cipher     = stm_aead_autodetect();",1)],
'create-asks-the-machine':[(Y,"    s->cipher = cipher != STM_AEAD_INVALID ? cipher : stm_aead_autodetect();","    s->cipher = stm_aead_autodetect();",1)],
'create-takes-any-number':[(Y,"    if (cipher != STM_AEAD_INVALID && stm_aead_tag_len(cipher) == 0) return STM_EINVAL;\n","",1)],
'format-forgets-the-choice':[(F,"stm_sync_create(pool, a, &wk, NULL, opts->cipher, &sync);","stm_sync_create(pool, a, &wk, NULL, 0, &sync);",1)],
'stats-ask-the-machine':[(F,"    out->cipher = stm_sync_cipher(fs->sync);","    out->cipher = stm_aead_autodetect();",1)],
'state-line-says-another':[(CT,"        stm_aead_name(stats.cipher),","        stm_aead_name(stm_aead_autodetect()),",1)],
# each tree
'allocator-asks-the-machine':[(AL,"    a->cx = *cx;\n","    a->cx = *cx;\n    a->cx.mode = stm_aead_autodetect();\n",1)],
'roots-ask-the-machine':[(AR,"    stm_tree_image_place(&r->im, r->boot, r->bdev, 0, cx);\n","    stm_btree_crypt_ctx p_ = *cx; p_.mode = stm_aead_autodetect();\n    stm_tree_image_place(&r->im, r->boot, r->bdev, 0, &p_);\n",1)],
'cas-asks-the-machine':[(CI,"    idx->cx = *cx;\n","    idx->cx = *cx;\n    idx->cx.mode = stm_aead_autodetect();\n",1)],
'datasets-ask-the-machine':[(DS,"    idx->engine_crypt_ctx = *cx;\n","    idx->engine_crypt_ctx = *cx;\n    idx->engine_crypt_ctx.mode = stm_aead_autodetect();\n",1)],
'repair-log-asks-the-machine':[(RL,"    rl->cx   = *cx;\n","    rl->cx   = *cx;\n    rl->cx.mode = stm_aead_autodetect();\n",1)],
'snapshots-ask-the-machine':[(SN,"    idx->cx = *cx;\n","    idx->cx = *cx;\n    idx->cx.mode = stm_aead_autodetect();\n",1)],
# the data
'a-write-asks-the-machine':[(Y,"    res->mode    = s->cipher;","    res->mode    = stm_aead_autodetect();",1)],
'a-read-asks-the-machine':[(Y,"    const stm_aead_mode mode = s->cipher;\n    size_t tag_len = stm_aead_tag_len(mode);\n    if (tag_len == 0) {\n        stm_ct_memzero(dek, sizeof dek);","    const stm_aead_mode mode = stm_aead_autodetect();\n    size_t tag_len = stm_aead_tag_len(mode);\n    if (tag_len == 0) {\n        stm_ct_memzero(dek, sizeof dek);",1)],
'a-chunk-asks-the-machine':[(Y,"stm_seal(s->cipher, s->metadata_key, nonce,","stm_seal(stm_aead_autodetect(), s->metadata_key, nonce,",1)],
'a-cold-read-asks-the-machine':[(Y,"            stm_status ds = stm_unseal(s->cipher, s->metadata_key, cnonce,","            stm_status ds = stm_unseal(stm_aead_autodetect(), s->metadata_key, cnonce,",1)],
'a-promotion-asks-the-machine':[(Y,"\n        stm_status ds = stm_unseal(s->cipher, s->metadata_key, cnonce,","\n        stm_status ds = stm_unseal(stm_aead_autodetect(), s->metadata_key, cnonce,",1)],
'a-scrub-asks-the-machine':[(Y,"        if (stm_extent_decrypt(s->cipher, dek, rec->paddrs[0],","        if (stm_extent_decrypt(stm_aead_autodetect(), dek, rec->paddrs[0],",1),(Y,"            stm_extent_decrypt(s->cipher, dek, rec->paddrs[0],","            stm_extent_decrypt(stm_aead_autodetect(), dek, rec->paddrs[0],",1)],
'a-send-asks-the-machine':[(N,"    const stm_aead_mode mode = stm_sync_cipher(h->sync);","    const stm_aead_mode mode = stm_aead_autodetect();",2)],
# round 6 (14b)
'the-streams-nonce-ends-in-the-pools-name':[(K,"    memcpy(out, nonce + 16, 16);\n    memcpy(out + 16, nonce, 16);\n","    memcpy(out, nonce, 32);\n",1)],
'a-refused-block-leaves-its-plaintext':[(XS,"    if (s != STM_OK && ct_len != 0) stm_ct_memzero(pt, ct_len);\n","",1)],
'a-format-refuses-its-cipher-last':[(F,"    if (opts->cipher != STM_AEAD_INVALID && stm_aead_tag_len(opts->cipher) == 0)\n        return STM_EINVAL;\n","",1)],
'the-last-fill-lets-the-drains-in':[(DB,"    const stm_status s = fill(arg);\n","    pthread_mutex_unlock(&buf->mu);\n    const stm_status s = fill(arg);\n    pthread_mutex_lock(&buf->mu);\n",1)],
'data-in-aegis-on-both-sides':[(Y,"    res->mode    = s->cipher;\n","    res->mode    = STM_AEAD_AEGIS256;\n",1),(Y,"    const stm_aead_mode mode = s->cipher;\n    size_t tag_len = stm_aead_tag_len(mode);\n    if (tag_len == 0) {\n        stm_ct_memzero(dek, sizeof dek);","    const stm_aead_mode mode = STM_AEAD_AEGIS256;\n    size_t tag_len = stm_aead_tag_len(mode);\n    if (tag_len == 0) {\n        stm_ct_memzero(dek, sizeof dek);",1),(Y,"stm_extent_decrypt(s->cipher, dek, rec->paddrs[0],","stm_extent_decrypt(STM_AEAD_AEGIS256, dek, rec->paddrs[0],",2),(N,"    const stm_aead_mode mode = stm_sync_cipher(h->sync);","    const stm_aead_mode mode = STM_AEAD_AEGIS256;",2),(Y,"stm_seal(s->cipher, s->metadata_key, nonce,","stm_seal(STM_AEAD_AEGIS256, s->metadata_key, nonce,",1),(Y,"stm_unseal(s->cipher, s->metadata_key, cnonce,","stm_unseal(STM_AEAD_AEGIS256, s->metadata_key, cnonce,",2),(Y,"    size_t tag_len = stm_aead_tag_len(s->cipher);\n    if (tag_len == 0) return STM_EINVAL;\n    size_t total_bytes = pt_len + tag_len;","    size_t tag_len = stm_aead_tag_len(STM_AEAD_AEGIS256);\n    if (tag_len == 0) return STM_EINVAL;\n    size_t total_bytes = pt_len + tag_len;",1),(Y,"    size_t ctag_len = stm_aead_tag_len(s->cipher);\n    if (ctag_len == 0u) return STM_EINVAL;","    size_t ctag_len = stm_aead_tag_len(STM_AEAD_AEGIS256);\n    if (ctag_len == 0u) return STM_EINVAL;",1),(Y,"        const size_t ctag_len = stm_aead_tag_len(s->cipher);","        const size_t ctag_len = stm_aead_tag_len(STM_AEAD_AEGIS256);",1)],
'a-rewrite-is-checked-in-the-machines':[(Y,"            stm_extent_decrypt(s->cipher, dek, rec->paddrs[0],","            stm_extent_decrypt(stm_aead_autodetect(), dek, rec->paddrs[0],",1)],
'an-attached-device-in-the-machines':[(Y,"    stm_btree_crypt_ctx dev_cx = sync_meta_cx(s);\n","    stm_btree_crypt_ctx dev_cx = sync_meta_cx(s);\n    dev_cx.mode = stm_aead_autodetect();\n",1)],
}
SUITES=(('test_crypto',''),('test_btree_store',''),('test_sync','cipher'),('test_sync','each_tree'),('test_send_recv','cipher'),('test_ctl','state'),('test_alloc',''),('test_cas_index',''),('test_repair_log',''),('test_dataset',''),('test_snapshot',''),('test_extent',''))
OWN={'a-format-refuses-its-cipher-last':(('test_fs','format'),),'the-last-fill-lets-the-drains-in':(('test_dirty_buffer',''),),'a-rewrite-is-checked-in-the-machines':(('test_scrub','replica_walk'),),'an-attached-device-in-the-machines':(('test_scrub','replica_walk'),('test_sync_multi','attach'))}
def plant(ed):
    s={f:open(f'{I}/{f}').read() for f in FILES}
    for f,a,b,c in ed:
        assert s[f].count(a)==c,(f,s[f].count(a),a); s[f]=s[f].replace(a,b)
    return s
if sys.argv[1:]==['check']:
    bad=0
    for n,ed in M.items():
        try: plant(ed)
        except AssertionError as e: bad+=1; print('NO ANCHOR',n,str(e)[:160])
    print(len(M)-1,'faults,',bad,'without their anchor'); sys.exit(bad!=0)
W=os.path.abspath(sys.argv[1]); only=sys.argv[2:]
def sh(c,**k): return subprocess.run(c,shell=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,**k)
os.makedirs(W,exist_ok=True)
r=sh(f"rsync -rlc --delete --exclude .git --exclude /b --exclude /tests/tharness.h {I}/ {W}/"); assert r.returncode==0,r.stdout
t=open(I+'/tests/tharness.h').read(); a='        stm_test_register(&stm_test_entry_##name_);'; assert t.count(a)==1
t=t.replace(a,'        if (!getenv("ONLYT") || strstr(#name_, getenv("ONLYT")))'+' '*8+'\\\n'+a)
t='#include <stdlib.h>\n#include <string.h>\n'+t
h=W+'/tests/tharness.h'
if not os.path.exists(h) or open(h).read()!=t: open(h,'w').write(t)
r=sh('cmake -S . -B b -DCMAKE_BUILD_TYPE=Release -DSTM_ENABLE_PQ=OFF',cwd=W); assert r.returncode==0,r.stdout[-400:]
bad=0
for n,ed in M.items():
    if only and n not in only: continue
    for f,s in plant(ed).items():
        p=f'{W}/{f}'
        if open(p).read()!=s: open(p,'w').write(s)
    t0=time.time(); r=sh('cmake --build b -j4 --target '+' '.join(x for x,_ in OWN.get(n,SUITES)),cwd=W)
    if r.returncode: print(n,'DOES NOT BUILD',[l for l in r.stdout.split('\n') if ' error: ' in l or '***' in l][:1],flush=True); bad+=1; continue
    t1=time.time(); by=None; fails=[]
    for x,o in OWN.get(n,SUITES):
        env=dict(os.environ); env.pop('ONLYT',None)
        if o: env['ONLYT']=o
        try:
            r=sh(f'./b/tests/{x}',cwd=W,env=env,timeout=1500)
            if r.returncode:
                by=x; out=r.stdout.split('\n')
                fails=[l.split()[1] for l in out if l.startswith('FAIL ')] or [l[:110] for l in out if 'broken' in l or 'TESTING' in l or 'available' in l][-1:]
                break
        except subprocess.TimeoutExpired: by=x+' (time)'; break
    ok=bool(by) if ed else not by; bad+=not ok
    if by and not ed: print('\n'.join(r.stdout.split('\n')[-120:]),flush=True)
    print(f"{'ok ' if ok else '???'} {n}: {by} {fails[:4]} (build {t1-t0:.0f} s, run {time.time()-t1:.0f} s)",flush=True)
print('done,',bad,'to look at')
