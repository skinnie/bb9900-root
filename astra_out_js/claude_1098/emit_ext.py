#!/usr/bin/env python3
"""Emit cave_ext for 1098 using ONLY self-contained _lib writers (relocatable):
  writeShort = invokestatic_lib mod0a cls40 rout0x7112  (verified: clientHello 0x1f7e/0x1fae)
  writeByte  = invokestatic_lib mod0a cls40 rout0x712c  (verified: clientHello 0x1db0, (buf,0))
Writes an EMPTY renegotiation_info (valid on an initial ClientHello) + supported_groups(secp256r1)
+ signature_algorithms(rsa_pkcs1_sha256, ecdsa_sha256) + ec_point_formats(uncompressed).
SNI and variable renegotiation-data are intentionally omitted (they need a byte[] writer / getDomainName
slot that the fixup-form invokevirtual cannot supply after relocation). Returns to 0x1fe4.
"""
import sys,struct
from pathlib import Path
HERE=Path(__file__).resolve().parent; sys.path.insert(0,str(HERE))
from coddis_1098 import decode_insns,OPNAMES
CODE=open(HERE/'net_rim_crypto-10_1098_code.bin','rb').read()
WS=bytes.fromhex('080a401271')   # writeShort(stream,int)
WB=bytes.fromhex('080a402c71')   # writeByte(stream,int)
RET=0x1fe4

def push(v):
    if 0<=v<=127: return bytes([0x24,v])        # bipush
    return bytes([0x26])+struct.pack('<i',v)    # iipush

def ws(v): return b'\x40'+push(v)+WS   # aload_1; push; writeShort
def wb(v): return b'\x40'+push(v)+WB   # aload_1; push; writeByte

def build(base):
    b=bytearray()
    # total extensions length = 5 (empty reneg) + 8 (groups) + 10 (sigalgs) + 6 (pointfmt) = 29
    b+=ws(29)
    # renegotiation_info: type 0xff01, ext_len 1, inner_len 0
    b+=ws(0xff01); b+=ws(1); b+=wb(0)
    # supported_groups: type 0x000a, ext_len 4, list_len 2, secp256r1 0x0017
    b+=ws(0x000a); b+=ws(4); b+=ws(2); b+=ws(0x0017)
    # signature_algorithms: type 0x000d, ext_len 6, list_len 4, 0x0401, 0x0403
    b+=ws(0x000d); b+=ws(6); b+=ws(4); b+=ws(0x0401); b+=ws(0x0403)
    # ec_point_formats: type 0x000b, ext_len 2, list_len 1 (byte), format 0 (byte)
    b+=ws(0x000b); b+=ws(2); b+=wb(1); b+=wb(0)
    # goto_w 0x1fe4
    disp=RET-(base+len(b)+1); assert -32768<=disp<=32767
    b+=bytes([0xa2])+struct.pack('<h',disp)
    return bytes(b)

if __name__=='__main__':
    base=0x3f71
    body=build(base)
    print(f"cave_ext @ {base:#x} len={len(body)} (budget 180)  ret 0x1fe4")
    print("bytes:",body.hex())
    # validate: disassemble; every invokestatic_lib must be 7112 or 712c; one trailing goto_w
    liboks=True; n_ws=n_wb=0
    for p,sz,op,nm,d in decode_insns(body,0,len(body)):
        raw=body[p:p+sz]
        if nm=='invokestatic_lib':
            rout=int.from_bytes(raw[3:5],'little')
            if raw[1]==0x0a and raw[2]==0x40 and rout==0x7112: n_ws+=1
            elif raw[1]==0x0a and raw[2]==0x40 and rout==0x712c: n_wb+=1
            else: liboks=False; print("  BAD lib token",raw.hex())
    print(f"  writeShort calls={n_ws} writeByte calls={n_wb} all-known-tokens={liboks}")
    last=list(decode_insns(body,0,len(body)))[-1]
    print(f"  tail op={OPNAMES[last[2]]} -> {base+last[0]+1+struct.unpack('<h',body[last[0]+1:last[0]+3])[0]:#x}")
