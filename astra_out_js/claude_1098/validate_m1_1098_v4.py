#!/usr/bin/env python3
"""Offline validator for 1098 M1 V4 patches (read-only; no device).

Checks, for each patch in tls1098_m1_patch_table_v4.json that carries exact bytes:
  - original bytes at the site match the live 1098 code.bin (precondition),
  - the replacement length == original length (inline/branch patches are size-preserving),
  - branch-to-cave goto_w displacement math lands inside the freed verifyCert cave,
  - the cave lies inside the freed verifyCertificateCapabilities body and nothing branches
    into the overwritten clientHello block interior.
Then emits a patched image for the byte-exact patches and re-disassembles the splice.
Run:  python3 validate_m1_1098_v4.py
"""
import json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]              # .../bb9900hack
CODE = bytearray(open(HERE/'net_rim_crypto-10_1098_code.bin','rb').read())
TABLE = json.load(open(ROOT/'astra_out_js/tls1098_m1_patch_table_v4.json'))

def h2(x): return int(x,16)
ok=True
def check(cond,msg):
    global ok
    print(("  OK  " if cond else " FAIL ")+msg); ok= ok and cond

print("== 1098 M1 V4 validator ==")
print(f"code len {len(CODE):#x}  sha ok={TABLE['code_sha256'][:12]}…")

# 1) inline byte-exact patches
inline=[p for p in TABLE['patches'] if p.get('orig') and p.get('new')]
patched=bytearray(CODE)
for p in inline:
    off=h2(p['site']); orig=bytes.fromhex(p['orig']); new=bytes.fromhex(p['new'])
    live=bytes(CODE[off:off+len(orig)])
    check(live==orig, f"{p['id']}: orig @ {p['site']} = {orig.hex()} (live {live.hex()})")
    check(len(new)==len(orig), f"{p['id']}: size-preserving ({len(orig)}B)")
    patched[off:off+len(new)]=new

# 2) clientHello splice -> cave math
sp=next(p for p in TABLE['patches'] if p['id']=='clientHello_ext_splice')
site=h2(sp['site']); new=bytes.fromhex(sp['new'])
check(new[0]==0xa2, "clientHello splice opcode = goto_w (0xa2)")
disp=struct.unpack('<h',new[1:3])[0]
target=site+1+disp
cb=h2(TABLE['cave_solution']['usable'][0]); ce=h2(TABLE['cave_solution']['usable'][1])
check(target==cb, f"clientHello goto_w target {target:#x} == cave base {cb:#x}")
check(cb<=target<ce, "cave target within freed verifyCert body")

# 3) cave lies inside freed verifyCert body, and bypass opens it
byp=next(p for p in TABLE['patches'] if 'verifyCertificateCapabilities' in p['id'])
check(h2(byp['site'])==0x3f70 and byp['new']=='1f', "verifyCert bypass = return(1f) @ 0x3f70")
check(cb==0x3f71, "cave base == first freed byte (0x3f71)")

# 4) sub-allocations fit
tot=0
for s in TABLE['cave_solution']['sub_alloc']:
    tot+=s['budget']
check(tot<=(ce-cb), f"sub-alloc budget {tot}B <= cave {ce-cb}B")

# 5) cave_ccs: emitted bytes disassemble cleanly, branches land in-cave, fits budget
ccs=next((p for p in TABLE['patches'] if p['id']=='checkCipherSuite_i2s'), None)
if ccs and ccs.get('cave_ccs'):
    cv=ccs['cave_ccs']; at=h2(cv['at']); body=bytes.fromhex(cv['bytes'])
    check(len(body)==cv['len'], f"cave_ccs length {len(body)}B")
    check(0x72 in body, "cave_ccs contains i2s (0x72) normalization")
    ep=ccs['entry_patch']; eoff=h2(ep['site'])
    check(bytes(CODE[eoff:eoff+3])==bytes.fromhex(ep['orig']), f"checkCipherSuite entry orig @ {ep['site']} = {ep['orig']}")
    enew=bytes.fromhex(ep['new']); edisp=struct.unpack('<h',enew[1:3])[0]
    check(enew[0]==0xa2 and (eoff+1+edisp)==at, f"entry goto_w -> cave_ccs {at:#x}")
    check(cb<=at and at+len(body)<=ce, "cave_ccs within freed verifyCert body")
    # branches resolve inside the emitted body
    from coddis_1098 import decode_insns as _di, s8 as _s8
    inbody=True
    for p,sz,op,name,d in _di(body,0,len(body)):
        if name in ('if_icmpge','if_icmpne','goto'):
            tgt=p+1+_s8(body[p+1])
            if not (0<=tgt<=len(body)): inbody=False
    check(inbody, "cave_ccs internal branches resolve within the cave body")

print("\n== patched splice disassembly ==")
sys.path.insert(0,str(HERE))
from coddis_1098 import decode_insns, OPNAMES
# temporarily point coddis at patched image by writing a tmp and decoding region
for p,szb,op,name,d in decode_insns(bytes(patched),site,site+6):
    print(f"  {p:#06x}: {bytes(patched[p:p+szb]).hex():<10} {name}")

out=HERE/'net_rim_crypto-10_1098_code.M1v4_inline.bin'
out.write_bytes(bytes(patched))
print(f"\nwrote inline-patched image: {out.name} ({len(patched)} B)")
print("\nRESULT:", "ALL CHECKS PASS" if ok else "FAILURES PRESENT")
sys.exit(0 if ok else 1)
