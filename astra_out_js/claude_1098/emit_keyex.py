#!/usr/bin/env python3
"""Emit + validate cave_keyex for 1098 (both TLS 0x5f14 and SSL 0x13e0 siblings).
Grounded: control flow / i2s / consts self-emitted; the map.get + checkcast tail and the
getstatic MAP token are COPIED VERBATIM from the live method (so loader fixups apply identically)."""
import struct, sys
from pathlib import Path
HERE=Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/claude_1098')
sys.path.insert(0,str(HERE))
from coddis_1098 import decode_insns, s8
CODE=open(HERE/'net_rim_crypto-10_1098_code.bin','rb').read()

SPECIAL=[-16345,-16349,0x003C]   # 0xC027, 0xC023, 0x003C  (signed-short normalized)
KEX_ID=0x2f                      # synthetic map key for the new (ECDHE/AES128-SHA256) suites

def build(method_off, getstatic_len=4):
    # live method layout: [dd enter_narrow][getstatic MAP (getstatic_len)][37 iload_0][01 ff ff 02 get][c2 ff ff checkcast][1b areturn]
    gs = CODE[method_off+1:method_off+1+getstatic_len]          # getstatic MAP token (copied)
    # find the tail (map.get + checkcast + areturn) in the live body, copied verbatim
    # body after getstatic: 37 | 01 ff ff 02 | c2 ff ff | 1b
    p = method_off+1+getstatic_len
    assert CODE[p]==0x37, f"expected iload_0 at {p:#x} got {CODE[p]:#x}"
    getcall = CODE[p+1:p+5]      # 01 ff ff 02
    chkcast = CODE[p+5:p+8]      # c2 ff ff
    assert CODE[p+5]==0xc2 and CODE[p+8]==0x1b, "tail shape mismatch"
    tail = bytes(getcall)+bytes(chkcast)+b'\x1b'   # map.get; checkcast; areturn

    out=bytearray(); fix=[]; labels={}
    def emit(*bs): out.extend(bs)
    emit(*gs)                     # getstatic MAP (map pushed, held across compares)
    for i,val in enumerate(SPECIAL):
        emit(0x37,0x72)           # iload_0; i2s
        emit(0x26); out.extend(struct.pack('<i',val))   # iipush val
        p_ne=len(out); emit(0x94,0x00); fix.append(('next%d'%i,p_ne))
        emit(0x24,KEX_ID)         # bipush 0x2f
        p_go=len(out); emit(0xa1,0x00); fix.append(('lookup',p_go))
        labels['next%d'%i]=len(out)
    emit(0x37,0x72)               # fallthrough key = i2s(suite)
    labels['lookup']=len(out)
    out.extend(tail)
    # resolve s8 branches
    for name,p in fix:
        d=labels[name]-(p+1)
        assert -128<=d<=127, (name,d)
        out[p+1]=d&0xff
    return bytes(out)

for tag,off,gslen,cave in [('TLS',0x5f14,4,0x4079),('SSL',0x13e0,4,None)]:
    body=build(off,gslen)
    print(f"\n=== cave_keyex {tag} (from method {off:#x}) len={len(body)} ===")
    print("bytes:",body.hex())
    for p,sz,op,name,d in decode_insns(body,0,len(body)):
        ex=''
        if name in('if_icmpne','goto'): ex=f"-> +{p+1+s8(body[p+1])}"
        print(f"  +{p:02x}: {body[p:p+sz].hex():<10} {name} {ex}")
    print(f"entry patch @ {off+1:#x}: keep dd@{off:#x}; goto_w -> cave")
