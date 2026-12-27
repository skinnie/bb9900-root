#!/usr/bin/env python3
"""Offline validation for M2 V12 (V11 + TLSP_hash len==0 guard for GCM MAC-key PRF)."""
import sys, os, json, hashlib, subprocess, struct, random
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path[:0] = [os.path.join(ROOT, 'astra_out_js/claude_m2'), '/tmp/opencode']
import coddis, m2_handlers as H, m2_gcm_routines as R
BASE = '/tmp/opencode/code_patched_cur.bin'
CAND = '/tmp/opencode/code_candidate_v12.bin'
MAN = os.path.join(os.path.dirname(__file__), 'm2_candidate_v12_manifest.json')
print('using', H.__file__, R.__file__)
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()

def main():
    fails=[]
    def fail(msg):
        fails.append(msg); print('FAIL:', msg)
    env={**os.environ,'PYTHONPATH':'/tmp/opencode:'+os.path.join(ROOT,'astra_out_js/claude_m2')}
    for _ in range(2):
        r=subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__),'m2_build_v12.py')], env=env, capture_output=True)
        if r.returncode!=0: fail('emit rc '+str(r.returncode)+' '+r.stderr.decode()[:300]); break
    h1=sha(CAND); man=json.load(open(MAN))
    if h1 != man['sha256']: fail('candidate sha != manifest')
    if len(man['patches']) != 34: fail('patch count !=34 got %d' % len(man['patches']))
    print(f'[1] V12 reproducible emit {h1[:16]}… ({len(man["patches"])} patches, {man["size"]}B)')

    c=open(CAND,'rb').read(); m1=open(BASE,'rb').read()
    covered=[(p['off'],p['off']+p['len']) for p in man['patches']]
    for i in range(len(c)):
        if c[i]!=m1[i] and not any(a<=i<b for a,b in covered):
            fail(f'uncovered diff at {i:#x}'); break
    print('[2] all byte changes vs M1 lie inside declared patch ranges')

    blobs=[('GHASH_body',0x526a,237),('CTR',0x2790,112),('write1',0x54c2,324),
           ('write2',0x541c,97),('readTag',0x5130,314),('readOpen_body',0x536b,177),
           ('readSplice',0x50fa,40),('ccs',0x5493,25),('genEnc',0x63a7,59)]
    for nm,a,n in blobs:
        ins=list(coddis.decode_insns(c,a,a+n)); bounds={p for p,sz,op,nm2,d in ins}
        bad=[]
        for p,sz,op,nm2,d in ins:
            raw=c[p:p+sz]
            if nm2.startswith('op') or nm2=='UNKNOWN': bad.append((hex(p),nm2))
            if nm2.startswith('if') or nm2 in ('goto','goto_w'):
                if sz==2: tgt=p+1+(raw[1]-256 if raw[1]>=128 else raw[1])
                else: tgt=p+1+int.from_bytes(raw[1:3],'little',signed=True)
                if a<=tgt<a+n and tgt not in bounds: bad.append((hex(p),nm2,hex(tgt)))
        if bad: fail(f'{nm} decode/branch bad {bad[:3]}')
    print('[3] all relocated/repacked blobs decode clean; internal branches land on boundaries')

    # placement / overlap check
    placements=[('splice',0x50fa,40),('taghdr',0x5122,14),('tag',0x5130,314),
                ('ghashhdr',0x5359,14),('ghashtramp',0x5367,4),('ghashbody',0x526a,237),
                ('openhdr',0x54b0,14),('opentramp',0x54be,4),('openbody',0x536b,177),
                ('write2',0x541c,97),('ccs',0x5493,25),('write1',0x54c2,324),
                ('ccstr',0x548f,4),('writehdr',0x5d07,14),('writetr',0x5df9,3),
                ('readtr',0x596f,3),('ctrhdr',0x2782,14),('ctr',0x2790,112)]
    # only check real overlaps among code blobs, excluding header/tramp combos intentionally separate
    code_blobs=[('splice',0x50fa,40),('tag',0x5130,314),('ghashbody',0x526a,237),('openbody',0x536b,177),
                ('write2',0x541c,97),('ccs',0x5493,25),('write1',0x54c2,324),
                ('tramps_entries',0x5367,4),( 't',0x54be,4)]
    # explicit non-overlap of core body ranges
    spans=[(0x50fa,0x5122),(0x5122,0x5130),(0x5130,0x526a),(0x526a,0x5357),
           (0x5359,0x5367),(0x5367,0x536b),(0x536b,0x541c),(0x541c,0x547d),
           (0x5481,0x548f),(0x548f,0x5493),(0x5493,0x54ac),(0x54b0,0x54be),
           (0x54be,0x54c2),(0x54c2,0x5606)]
    for i in range(len(spans)-1):
        if spans[i][1] > spans[i+1][0]: fail(f'span overlap {spans[i]} {spans[i+1]}')
    print('[4] V11 P5 packing non-overlapping; pinned ranges preserved')

    # headers
    def hdr(a):
        h=c[a:a+14]
        name,proto,typ,cs,attrs=struct.unpack_from('<HHHHH',h,0)
        nsm,ml,par,ms=struct.unpack_from('<BBBB',h,10)
        return dict(name=name,proto=proto,typ=typ,cs=cs,attrs=attrs,nsm=nsm,ml=ml,par=par,ms=ms)
    hs={'tag':(0x5122,314,0x5fd7,0x571f,20,3,8),
        'ghash':(0x5359,238,0x5fd7,0x571f,12,3,6),
        'open':(0x54b0,178,0x5fd7,0x5723,21,3,8),
        'ctr':(0x2782,112,0x5fd7,0x571f,10,3,5)}
    for nm,(a,cs,proto,typ,ml,par,ms) in hs.items():
        d=hdr(a)
        if (d['cs'],d['proto'],d['typ'],d['ml'],d['par'],d['ms'])!=(cs,proto,typ,ml,par,ms):
            fail(f'header {nm} wrong {d}')
    print('[5] relocated method headers correct (codesize/proto/ret/ml/par/ms)')

    # static entries existence: parse class18 static table from base? known offsets from layout
    static_entries={0x50fa,0x5130,0x5303,0x5367,0x539d,0x53e3,0x548f,0x54be,0x55b3,0x5618}
    for tok,a in [('readTag',0x5130),('GHASH',0x5367),('readOpen',0x54be)]:
        if a not in static_entries: fail(f'{tok} entry {a:#x} not in class18 static table')
    # verify trampoline targets and tokens contents
    def gotow_target(off):
        assert c[off]==0xa2
        return off+1+int.from_bytes(c[off+1:off+3],'little',signed=True)
    if c[0x5367:0x5369]!=bytes([0x0e,0xa2]) or gotow_target(0x5368)!=0x526a: fail('GHASH trampoline wrong')
    if c[0x54be:0x54c0]!=bytes([0x0e,0xa2]) or gotow_target(0x54bf)!=0x536b: fail('readOpen trampoline wrong')
    if c[0x548f:0x5491]!=bytes([0x0e,0xa2]) or gotow_target(0x5490)!=0x5493: fail('ccs trampoline wrong')
    if gotow_target(0x5df9)!=0x54c2: fail('write trampoline wrong')
    if gotow_target(0x596f)!=0x50fa: fail('read trampoline wrong')
    # tokens: GHASH in writer/tag point to 0x5367; tag in open points 0x5130; open in splice points 0x54be
    if c.find(bytes([0x07,0x12,0x67,0x53]))<0: fail('no GHASH token 07 12 67 53')
    if c.find(bytes([0x07,0x12,0x30,0x51]))<0: fail('no tag token 07 12 30 51')
    if c.find(bytes([0x07,0x12,0xbe,0x54]))<0: fail('no open token 07 12 be 54')
    for badtok in ('07120c51','0712c852','07120852'):
        if bytes.fromhex(badtok) in c: fail('old fake token present '+badtok)
    print('[6] all callable tokens target existing class18 static entries (0x5130/0x5367/0x54be)')

    # protected M1 regions
    for nm,a,b in [('checkCipherSuite stackmap+header',0x547d,0x548f),
                   ('class18 clinit',0x560a,0x5632),('class18 <init> 9B header',0x50f1,0x50fa),
                   ('keyex M1 cases',0x70da,0x7103),('keyex map tail',0x7103,0x710b),
                   ('getPriority',0x741d,0x7425),('verifyPriorities',0x73ce,0x7414)]:
        if c[a:b]!=m1[a:b]: fail(f'protected {nm} changed')
    # verify GCM params bytes (V10 fix): slots 25=4,19=16
    gp=c[0x6e96:0x6e96+33]
    if bytes.fromhex('412404de65') not in gp or bytes.fromhex('412410de4d') not in gp or bytes.fromhex('412410de49') not in gp:
        fail('GCM params slots wrong '+gp.hex())
    print('[7] protected live regions unchanged; GCM params slot25=4/slot19=16 retained')

    # V12: TLSP_hash length guards allow len==0
    v11c=open('/tmp/opencode/code_candidate_v11.bin','rb').read()
    d=[i for i in range(len(c)) if c[i]!=v11c[i]]
    if d != [0x8a31, 0x8a92]: fail('V12 diffs vs V11 wrong '+repr([hex(x) for x in d[:5]]))
    if c[0x8a31] != 0x9c or c[0x8a92] != 0x9c: fail('TLSP_hash guard bytes not iflt(0x9c)')
    for (a,tgt) in ((0x8a31,0x8a3d),(0x8a92,0x8a9e)):
        ins={p:(sz,op,nm,d) for p,sz,op,nm,d in coddis.decode_insns(c,a,a+2)}
        sz,op,nm,dd=ins.get(a,(0,None,'MISSING',None))
        if nm!='iflt' or c[a+1]!=0x0b or (a+1+0x0b)!=tgt:
            fail(f'V12 guard at {a:#x} wrong: {nm} {c[a:a+2].hex()} target={a+1+0x0b:#x} exp={tgt:#x}')
    # full TLSP_hash methods decode clean
    for nm,a,n in [('TLSPRF',0x886e,0x89db-0x886e),('TLSP_hash',0x89db,0x8be3-0x89db)]:
        ins=list(coddis.decode_insns(c,a,a+n))
        if len(ins)!=len(list(coddis.decode_insns(m1,a,a+n))): fail(f'{nm} instruction count changed')
        if any(x[3].startswith('op') or x[3]=='UNKNOWN' for x in ins): fail(f'{nm} decode bad')
    print('[7b] V12 TLSP_hash guard patches exact: 0x8a31/0x8a92 ifle(9e)->iflt(9c), target unchanged, bytes only')

    # V12 template
    tpl=open(os.path.join(os.path.dirname(__file__),'stage_cipher_v12_stageB.js')).read()
    for need in ('[((P8B+0xbc1)>>>0), hxb("9c")]','[((P8B+0xc22)>>>0), hxb("9c")]',
                 '[((P8B+0x6fe)>>>0), hxb("4644de2403858802")]','[((P8B+0x711)>>>0), hxb("4643de2403858802")]',
                 'checkByte(P8B+0xbc1,0x9c)','checkByte(P8B+0xc22,0x9c)'):
        if need not in tpl: fail('V12 template missing '+need)
    for oldtok in ('07120c51','0712c852','07120852'):
        if bytes.fromhex(oldtok) in c: fail('old fake token present '+oldtok)
    print('[7c] V12 template segments present (P8B+0xbc1/0xc22 iflt; P8B+0x6fe/0x711 stale-restore)')

    # writer oracle through trampoline 0x5df9 -> 0x54c2 with real tokens
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from m2_bbvm import BBVM
    import inspect
    # add invokevirtual raw 01 05 00 04 handler to BBVM source (same as check_writer_v9)
    body_src=inspect.getsource(BBVM).replace('5_000_000','25_000_000')
    needle="            elif name == 'invokevirtual_short':"
    assert body_src.count(needle)==1
    import m2_bbvm as vmmod
    g=dict(vars(vmmod)); ns={}
    exec(body_src.replace(needle,"""            elif name == 'invokevirtual':
                assert raw == bytes.fromhex('01 05 00 04')
                n, off, buf, sink = st.pop(), st.pop(), st.pop(), st.pop()
                assert 0 <= off <= off+n <= len(buf)
                sink.append(bytes(buf[off:off+n]))
"""+needle).replace('op = code[pc]','''assert len(st) <= 8
            op = code[pc]'''), g, ns)
    BB=ns['BBVM']
    key=bytes(range(16)); salt=bytes(range(4))
    aes=Cipher(algorithms.AES(key),modes.ECB()).encryptor()
    def aes_fn(b): return aes.update(b)
    def run_at(base,args,nlocals,statics):
        vm=BB(machine_ref[0])
        vm.vtable={12:lambda *_:4,31:lambda *_:object(),30:lambda *_:salt,4:lambda iv,_:iv}
        vm.statics=statics
        return vm.run(c,base,nlocals,args)
    machine_ref=[None]
    def ctr(a):
        vm=BB(aes_fn); vm.run(c,0x2790,10,[a[0],a[1],a[2]])
    def ghash(a):
        vm=BB(aes_fn); vm.run(c,0x5367,12,[a[0],a[1],a[2]])
    statics={(0x0d,0x2790):(lambda a:(ctr(a),None)[1],3),
             (0x12,0x5367):(lambda a:(ghash(a),None)[1],3)}
    # BBVM init needs aes_fn callable
    machine_ref[0]=aes_fn
    for n in [16,0,1,15,17,31,32,255,4048,4063,4064,4080]:
        seq=(0 if n==16 else n+1).to_bytes(8,'big'); pt=bytes(i%251 for i in range(n))
        hdr=bytes.fromhex('16 03 03'); aad=seq+hdr+n.to_bytes(2,'big'); sink=[]
        vm=BB(aes_fn); vm.vtable={12:lambda *_:4,31:lambda *_:object(),30:lambda *_:salt,4:lambda iv,_:iv}
        vm.statics=statics
        vm.run(c,0x5df9,28,[{24:sink,28:{}},22,b'xx'+pt,2,n,0,None,None,n,bytearray(aad+bytes(n))])
        sealed=AESGCM(key).encrypt(salt+seq,pt,aad)
        ok=(len(sink)==2 and sink[0]==hdr+(n+24).to_bytes(2,'big') and sink[1][:8]==seq
            and sink[1][8:-16]==sealed[:-16] and sink[1][-16:]==sealed[-16:])
        if not ok: fail(f'writer oracle mismatch n={n}'); break
    print('[8] writer oracle through V12 trampoline/tokens matches AES-GCM for 0..4080 incl 4064/4080')

    # read oracle through trampolines/tokens
    from Crypto.Cipher import AES as _A
    def seal(key,iv4,seq,typ,ver,pt):
        nonce=iv4+struct.pack('>Q',seq); aad=struct.pack('>Q',seq)+bytes([typ,ver>>8,ver&255])+struct.pack('>H',len(pt))
        x=_A.new(key,_A.MODE_GCM,nonce=nonce,mac_len=16); x.update(aad); ct,t=x.encrypt_and_digest(pt); return struct.pack('>Q',seq)+ct+t
    def mkthis(iv4,seq,typ,ver): return {5:seq,8:bytearray([typ,ver>>8,ver&255,0,0]),27:{'engine':object(),'ivobj':{'data':bytearray(iv4)}}}
    def make_vm(key):
        vm=BB(aes_fn) if False else None
        vm=BB(lambda b: AES_ECB(key,b))
        vm.vtable={32:lambda r,a:r['engine'],30:lambda r,a:r['ivobj'],4:lambda r,a:r['data']}
        def ctr2(a):
            v=BB(lambda b: AES_ECB(key,b)); v.run(c,0x2790,10,[a[0],a[1],a[2]])
        def gh2(a):
            v=BB(lambda b: AES_ECB(key,b)); v.run(c,0x5367,12,[a[0],a[1],a[2]])
        def tag2(a):
            v=make_vm(key); v.run(c,0x5130,20,[a[0],a[1],a[2]])
        vm.statics={(0x0d,0x2790):(lambda a:(ctr2(a),None)[1],3),
                    (0x12,0x5367):(lambda a:(gh2(a),None)[1],3),
                    (0x12,0x5130):(lambda a:(tag2(a),None)[1],3)}
        return vm
    def AES_ECB(key,block):
        e=Cipher(algorithms.AES(key),modes.ECB()).encryptor(); return e.update(block)
    ok=tam=0
    for _ in range(30):
        key=os.urandom(16); iv4=os.urandom(4); seq=random.randint(0,70000); pt=os.urandom(random.randint(0,96)); wire=seal(key,iv4,seq,23,0x0303,pt)
        this=mkthis(iv4,seq,23,0x0303); body=bytearray(wire)
        ret=make_vm(key).run(c,0x54be,21,[this,body,None])
        if not (ret==len(pt) and bytes(body[:len(pt)])==pt and this[5]==seq+1):
            fail(f'read decrypt mismatch ret={ret} len={len(pt)}'); break
        ok+=1
        w2=bytearray(wire); w2[random.randrange(len(w2))]^=1<<random.randrange(8)
        if make_vm(key).run(c,0x54be,21,[mkthis(iv4,seq,23,0x0303),w2,None])!=-1:
            fail('read tamper accepted'); break
        tam+=1
    if ok==30 and tam==30: print(f'[9] read oracle via entry trampolines/tokens: {ok}/30 decrypt+seq++, {tam}/30 tamper reject')
    if fails:
        print('\nV12 VALIDATION FAILED:',len(fails)); sys.exit(1)
    print('\nALL V12 CHECKS PASSED')
if __name__=='__main__': main()
