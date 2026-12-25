#!/usr/bin/env python3
"""Offline validator for 1098 M1 V5 (read-only; no device).
Verifies preconditions, applies the emitted cave handlers + inline patches + entry redirects
to a copy of the live 1098 code, re-disassembles each handler, checks branch/cave invariants,
and writes a partially-patched image. Pending (un-emitted) handlers are reported, not applied.
"""
import json, struct, sys
from pathlib import Path
HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[1]
sys.path.insert(0,str(HERE))
from coddis_1098 import decode_insns, s8
CODE=bytearray(open(HERE/'net_rim_crypto-10_1098_code.bin','rb').read())
T=json.load(open(ROOT/'astra_out_js/tls1098_m1_patch_table_v6.json'))
def h(x): return int(x,16)
ok=True
def ck(c,m):
    global ok; print(("  OK  " if c else " FAIL ")+m); ok=ok and c

print("== 1098 M1 V6 validator ==")
img=bytearray(CODE)
cb,ce=h(T['cave']['usable'][0]),h(T['cave']['usable'][1])

# 1) inline patches
for p in T['inline_patches']:
    off=h(p['site']); orig=bytes.fromhex(p['orig']); new=bytes.fromhex(p['new'])
    ck(bytes(CODE[off:off+len(orig)])==orig, f"inline {p['id']}: orig @ {p['site']} = {orig.hex()}")
    ck(len(new)==len(orig), f"inline {p['id']}: size-preserving")
    img[off:off+len(new)]=new

# 2) emitted handlers -> write into cave, check containment + no overlap
spans=[]
for hh in T['emitted_handlers']:
    at=h(hh['at']); body=bytes.fromhex(hh['bytes'])
    ck(len(body)==hh['len'], f"{hh['name']}: declared len {hh['len']}")
    ck(cb<=at and at+len(body)<=ce, f"{hh['name']}: within cave [{at:#x}..{at+len(body):#x}]")
    for s,e in spans: ck(not(at<e and s<at+len(body)), f"{hh['name']}: no overlap")
    spans.append((at,at+len(body)))
    img[at:at+len(body)]=body

# 3) entry-patch redirects (goto_w into cave), orig verified, keep-byte preserved
for name,ep in T['entry_patches'].items():
    site=h(ep['patch_site']); gw=bytes.fromhex(ep['goto_w'])
    ck(gw[0]==0xa2, f"{name}: entry goto_w opcode")
    disp=struct.unpack('<h',gw[1:3])[0]; tgt=site+1+disp
    want=next(h(x['at']) for x in T['emitted_handlers'] if x['name']==name)
    ck(tgt==want, f"{name}: entry goto_w {ep['patch_site']} -> {tgt:#x} == cave {want:#x}")
    img[site:site+3]=gw

# 4) re-disassemble each handler from the PATCHED image; branches resolve inside its own span
for hh in T['emitted_handlers']:
    at=h(hh['at']); body=bytes(img[at:at+hh['len']]); good=True
    for p,sz,op,nm,d in decode_insns(body,0,len(body)):
        if nm in('if_icmpge','if_icmpne','goto'):
            t=p+1+s8(body[p+1]); good=good and (0<=t<=len(body))
    ck(good, f"{hh['name']}: internal branches resolve in-span (post-patch)")

# 5) clientHello splice targets the RESERVED cave_ext base (not an emitted handler)
spl=next(p for p in T['inline_patches'] if p['id']=='clientHello_ext_splice')
gw=bytes.fromhex(spl['new']); disp=struct.unpack('<h',gw[1:3])[0]
ext=next(hh for hh in T['emitted_handlers'] if hh['name']=='cave_ext')
ck(h('0x1f9a')+1+disp==h(ext['at']), f"clientHello splice -> EMITTED cave_ext base {ext['at']}")
# cave_ext tail goto_w must return to 0x1fe4
eb=bytes.fromhex(ext['bytes']); ea=h(ext['at'])
ck(eb[-3]==0xa2 and (ea+len(eb)-3+1+struct.unpack('<h',eb[-2:])[0])==h('0x1fe4'), "cave_ext tail goto_w -> 0x1fe4")
# reserved spans must not overlap emitted handlers
for r in T['reserved_pending_caves']:
    rs,re=h(r['at']),h(r['end'])
    for hh in T['emitted_handlers']:
        a=h(hh['at']); e=a+hh['len']
        ck(not(a<re and rs<e), f"reserved {r['name']} no overlap with {hh['name']}")

# 6) keyex design + ordinals recorded
ck('0x2f' in json.dumps(T['keyex_design']), "keyex synthetic key 0x2f recorded")
ck(T['ec_ordinals_verified']['ECPublicKey']==35, "EC ordinals verified (ECPublicKey=35)")

out=HERE/'net_rim_crypto-10_1098_code.M1v6_partial.bin'
out.write_bytes(bytes(img))
print(f"\nwrote partially-patched image: {out.name} ({len(img)} B)")
print(f"pending handlers (not applied): {[p['handler'] for p in T['pending']]}")
print("RESULT:", "ALL CHECKS PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
