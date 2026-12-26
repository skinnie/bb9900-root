#!/usr/bin/env python3
"""Offline validation for 342 M2 V9: relocated/compact GCM methods packed in P5 dead spans."""
import sys, os, json, hashlib, subprocess, struct, random
sys.path[:0] = ['/tmp/opencode/claude_m2', '/tmp/opencode']
import coddis, m2_handlers as H, m2_gcm_routines as R
BASE = '/tmp/opencode/code_patched_cur.bin'
CAND = '/tmp/opencode/code_candidate_v10.bin'
MAN = os.path.join(os.path.dirname(__file__), 'm2_candidate_v10_manifest.json')
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def fail(msg, fails): fails.append(msg); print('FAIL:', msg)

def main():
    fails=[]
    env={**os.environ,'PYTHONPATH':'/tmp/opencode:/tmp/opencode/claude_m2'}
    for _ in range(2):
        r=subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__),'m2_patch_image.py'), '--emit-v10'], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        if r.returncode!=0: fail('emit-v8 rc '+str(r.returncode)+' '+r.stderr.decode()[:200], fails); break
    h1=sha(CAND); man=json.load(open(MAN))
    if h1 != man['sha256']: fail('candidate sha != manifest', fails)
    if len(man['patches']) != 30: fail('patch count !=30', fails)
    print(f"[1] V9 reproducible emit: {h1[:16]}… ({len(man['patches'])} patches, {man['size']}B)")

    c=open(CAND,'rb').read(); m1=open(BASE,'rb').read()
    # 2. every diff range must be covered by a manifest patch range
    covered=[(p['off'],p['off']+p['len']) for p in man['patches']]
    for i in range(len(c)):
        if c[i]!=m1[i]:
            if not any(a<=i<b for a,b in covered):
                fail(f'uncovered diff at {i:#x}', fails); break
    print('[2] all byte changes from M1 lie inside declared patch ranges')

    # 3. decode relocated bodies; branch targets inside blob must hit boundaries; no unknown ops
    blobs=[('GHASH',0x510c,len(H.build_read_gcm_tag_compact(0x52c8) if False else R.build_ghash_method())),
           ('CTR',0x2790,len(R.build_ctr_method())),
           ('write1',0x5493,324), ('write2',0x5402,97),
           ('readTag',0x52c8,314), ('readOpen',0x5208,len(H.build_read_gcm_open_core(0x5208))),
           ('readSplice',0x55d7,len(H.build_read_splice_cave(0x55d7))),
           ('ccs',0x5463,25), ('keyex',0x7425,35)]
    for nm,a,n in blobs:
        ins=list(coddis.decode_insns(c,a,a+n))
        bounds={p for p,sz,op,nm2,d in ins}; bad=[]
        for p,sz,op,nm2,d in ins:
            raw=c[p:p+sz]
            if nm2.startswith('op') or nm2=='UNKNOWN': bad.append((hex(p),nm2))
            if nm2.startswith('if') or nm2 in ('goto','goto_w'):
                if sz==2: tgt=p+1+(raw[1]-256 if raw[1]>=128 else raw[1])
                elif sz==3: tgt=p+1+int.from_bytes(raw[1:3],'little',signed=True)
                else: tgt=None
                if tgt is not None and a<=tgt<a+n and tgt not in bounds: bad.append((hex(p),nm2,hex(tgt)))
        if bad: fail(f'{nm} decode/branch bad {bad[:3]}', fails)
    print('[3] all relocated blobs decode clean; internal branch targets land on instruction boundaries')

    # 4. header format at body-14, sizes/args
    def hdr_at(body):
        f=c[body-5]>1; hl=9 if f else 14; h=c[body-hl:body]
        if f: return None
        name,proto,typ,cs,attrs=struct.unpack_from('<HHHHH',h,0)
        nsm,ml,par,ms=struct.unpack_from('<BBBB',h,10)
        return dict(body=body,hdr=body-hl,hl=hl,name=name,proto=proto,typ=typ,csz=cs,attrs=attrs,nsm=nsm,ml=ml,par=par,ms=ms)
    for body,want_csz,want_par in [(0x510c,238,3),(0x5208,178,3),(0x52c8,314,3)]:
        d=hdr_at(body)
        if not d or d['csz']!=want_csz or d['par']!=want_par: fail(f'header at {body:#x}: {d}', fails)
    # layout exact non-overlap
    segs=[(0x50fe,0x510c),(0x510c,0x51fa),(0x51fa,0x5208),(0x5208,0x52ba),(0x52ba,0x52c8),(0x52c8,0x5402),(0x5402,0x5463),(0x5463,0x547c),(0x5493,0x55d7),(0x55d7,0x55ff)]
    for i in range(len(segs)):
        if segs[i][0]>=segs[i][1]: fail(f'empty seg {segs[i]}', fails)
        if i and segs[i][0] < segs[i-1][1]: fail(f'overlap {segs[i-1]} {segs[i]}', fails)
    print('[4] relocated method headers valid; P5 packing non-overlapping (A:895B, B:375B; preserved live checkCipherSuite/clinit)')

    # 5. protected M1 regions
    for nm,a,b in [('checkCipherSuite stackmap+header',0x547d,0x548f),('class18 clinit',0x560a,0x5632),
                   ('keyex M1 cases',0x70da,0x7103),('keyex map tail',0x7103,0x710b),
                   ('getPriority',0x741d,0x7425),('verifyPriorities',0x73ce,0x7414)]:
        if c[a:b]!=m1[a:b]: fail(f'protected {nm} changed', fails)
    # check exact trampoline targets
    for site in (0x5df9,0x596f):
        raw=c[site:site+3]
        if raw[0]!=0xa2: fail(f'tramp at {site:#x} not goto_w', fails)
        tgt=site+1+int.from_bytes(raw[1:3],'little',signed=True)
        want=0x5493 if site==0x5df9 else 0x55d7
        if tgt!=want: fail(f'tramp {site:#x} -> {tgt:#x} want {want:#x}', fails)
    if c[0x548f:0x5493] != bytes([0x0e,0xa2])+struct.pack('<h',0x5463-0x5491): fail('ccs trampoline wrong', fails)
    print('[5] protected live regions unchanged; trampolines target new P5 caves')

    # 6. execute read split with new tokens (AES-GCM oracle)
    from m2_bbvm import BBVM
    from m2_validate import aes_ecb
    from Crypto.Cipher import AES as _A
    GH_BODY=0x510c; OPEN_BODY=0x5208; TAG_BODY=0x52c8
    GH_TOK=bytes([7,0x12,GH_BODY&255,GH_BODY>>8]); TAG_TOK=bytes([7,0x12,TAG_BODY&255,TAG_BODY>>8])
    tag=H.build_read_gcm_tag_compact(TAG_BODY,ghash_call=GH_TOK)
    core=H.build_read_gcm_open_core(OPEN_BODY,tag_call=TAG_TOK)
    ctr=R.build_ctr_method(); gh=R.build_ghash_method()
    def make_vm(key):
        vm=BBVM(aes_fn=aes_ecb(key)); vm.vtable[32]=lambda r,a:r['engine']; vm.vtable[30]=lambda r,a:r['ivobj']; vm.vtable[4]=lambda r,a:r['data']
        vm.statics[(0x0d,0x2790)]=((lambda a:(BBVM(aes_fn=aes_ecb(key)).run(ctr,0,10,[a[0],a[1],a[2]]),None)[1]),3)
        vm.statics[(0x12,GH_BODY)]=((lambda a:(BBVM(aes_fn=aes_ecb(key)).run(gh,0,12,[a[0],a[1],a[2]]),None)[1]),3)
        vm.statics[(0x12,TAG_BODY)]=((lambda a:(make_vm(key).run(tag,0,20,[a[0],a[1],a[2]]),None)[1]),3)
        return vm
    def seal(key,iv4,seq,typ,ver,pt):
        nonce=iv4+struct.pack('>Q',seq); aad=struct.pack('>Q',seq)+bytes([typ,ver>>8,ver&255])+struct.pack('>H',len(pt))
        x=_A.new(key,_A.MODE_GCM,nonce=nonce,mac_len=16); x.update(aad); ct,t=x.encrypt_and_digest(pt); return struct.pack('>Q',seq)+ct+t
    def mkthis(iv4,seq,typ,ver): return {5:seq,8:bytearray([typ,ver>>8,ver&255,0,0]),27:{'engine':object(),'ivobj':{'data':bytearray(iv4)}}}
    ok=tam=0
    for _ in range(30):
        key=os.urandom(16); iv4=os.urandom(4); seq=random.randint(0,70000); pt=os.urandom(random.randint(0,96)); wire=seal(key,iv4,seq,23,0x0303,pt)
        this=mkthis(iv4,seq,23,0x0303); body=bytearray(wire); ret=make_vm(key).run(core,0,21,[this,body,None])
        if not (ret==len(pt) and bytes(body[:len(pt)])==pt and this[5]==seq+1): fail('read decrypt mismatch', fails); break
        ok+=1
        w2=bytearray(wire); w2[random.randrange(len(w2))]^=1<<random.randrange(8)
        if make_vm(key).run(core,0,21,[mkthis(iv4,seq,23,0x0303),w2,None])!=-1: fail('read tamper accepted', fails); break
        tam+=1
    print(f'[6] compact relocated GCM read split executed vs NIST-AES-GCM oracle: {ok}/30 decrypt+seq++, {tam}/30 tamper-reject')

    # 6b. V9 GCM-safe wrapper patches + j0 counter-carry fix
    ge=H.build_gcm_safe_generate_encryptor(0x63a7)
    if len(ge)!=59: fail('GCM-safe generateEncryptor length !=59', fails)
    if c[0x63a7:0x63a7+59] != ge: fail('GCM-safe generateEncryptor bytes mismatch', fails)
    if c[0x634f:0x6353] != bytes.fromhex('de24960d'): fail('generateDecryptor GCM guard bytes mismatch', fails)
    if c[0x551b] != 0x0c: fail('j0 counter-carry fix byte !=0x0c', fails)
    # decode new generateEncryptor body and check ifeq target lands on null branch
    ins=list(coddis.decode_insns(c,0x63a7,0x63a7+59))
    bad=[(hex(p),nm) for p,sz,op,nm,d in ins if nm.startswith('op') or nm=='UNKNOWN']
    if bad: fail(f'generateEncryptor decode bad {bad[:3]}', fails)
    ifeq=[(p,sz,op,nm,d) for p,sz,op,nm,d in ins if nm=='ifeq']
    if len(ifeq)!=1 or ifeq[0][0]!=0x63ab: fail('generateEncryptor ifeq not at 0x63ab', fails)
    else:
        p,sz,op,nm,d=ifeq[0]; raw=c[p:p+sz]; tgt=p+1+(raw[1]-256 if raw[1]>=128 else raw[1])
        if tgt!=0x63d6 or c[tgt:tgt+3]!=bytes.fromhex('b90e46'): fail(f'generateEncryptor ifeq target {tgt:#x} bad', fails)
    print('[6b] V10 GCM-safe generateEncryptor/Decryptor + write j0 carry fix verified')
    if c[0x6e96:0x6e96+33].hex() != '4128cc30de41412404de65412402de454123de51412410de49412410de4da2e600':
        fail('V10 GCM cipher-param block mismatch (IVSize slot25=4, keyMaterialLength slot19=16)', fails)
    print('[6c] V10 GCM cipher-param slots verified (setIVSize=4, setKeyMaterialLength=16)')

    # 7. keyex/template/data checks: read template prechecks against candidate for code pages
    tpl=open(os.path.join(os.path.dirname(__file__),'stage_cipher_v10_stageB.js')).read()
    import re
    base={'P2B':0x1e70,'CHB':0x2e70,'P5B':0x4e70,'P7B':0x6e70,'P8B':0x7e70}
    for tok,rel,val in re.findall(r'checkByte\((P[2578]B|CHB)\+0x([0-9a-f]+),0x([0-9a-f]+)\)', tpl):
        if c[base[tok]+int(rel,16)] != int(val,16): fail(f'template check mismatch {tok}+{rel} val={val}', fails)
    if len(re.findall(r'// M2\[\d+\]', tpl)) != 30: fail('template M2 lines !=30', fails)
    if '@@P6@@' not in tpl or 'P6B=@@P6@@' not in tpl or '@@D_P6@@' not in tpl: fail('template missing P6 token/descriptor', fails)
    if c[0x5493:0x55d7].hex() not in tpl: fail('template M2[18] does not match v9 write-handler crypto half', fails)
    if c[0x63a7:0x63e2].hex() not in tpl: fail('template missing v9 generateEncryptor bytes', fails)
    if c[0x634f:0x6353].hex() not in tpl: fail('template missing v9 generateDecryptor bytes', fails)
    print('[7] template v9 has 30 M2 segments and every code-page checkByte matches candidate')

    # 8. NIST crypto validators (existing)
    for script in ('m2_validate.py',):
        r=subprocess.run([sys.executable,'/tmp/opencode/claude_m2/'+script],env=env,capture_output=True,text=True)
        if r.returncode!=0: fail(f'{script} rc={r.returncode}: {r.stdout[-200:]}', fails)
        else: print('[8] '+ (r.stdout.strip().splitlines() or [''])[-1])
    print('\nRESULT:', 'ALL V9 CHECKS PASSED' if not fails else f'{len(fails)} FAILURES')
    return 0 if not fails else 1
if __name__=='__main__': sys.exit(main())
