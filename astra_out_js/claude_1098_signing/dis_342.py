#!/usr/bin/env python3
"""Disassemble 342/5.1.0.276 chevka_payload blob: VA=0x40000000 + blob_off - 0xC."""
import sys
from capstone import *
d=open('chevka_extract/chevka_payload.bin','rb').read(); HDR=0xC
v2f=lambda v: v-0x40000000+HDR
def read_cstr(va):
    o=v2f(va)
    if o<0 or o>=len(d): return None
    e=d.find(b'\0',o,o+160)
    b=d[o:e] if e>0 else b''
    if len(b)>=2 and all(32<=c<127 or c in (9,10,13) for c in b): return b.decode('latin1')
    return None
def dis(a,b,mode=CS_MODE_ARM):
    md=Cs(CS_ARCH_ARM,mode)
    for ins in md.disasm(d[v2f(a):v2f(b)],a):
        note=''
        if ins.mnemonic in ('add','sub') and ', pc,' in ins.op_str:
            try:
                parts=[p.strip() for p in ins.op_str.split(',')]; imm=int(parts[2].split('#')[1],0)
                tgt=ins.address+8+(imm if ins.mnemonic=='add' else -imm)
                s=read_cstr(tgt); note=f'  ; -> {hex(tgt)} {s!r}' if s else f'  ; -> {hex(tgt)}'
            except Exception: pass
        print(f'{ins.address:08x}: {ins.bytes.hex():<8} {ins.mnemonic:<8} {ins.op_str}{note}')
if __name__=='__main__': dis(int(sys.argv[1],0),int(sys.argv[2],0),CS_MODE_THUMB if len(sys.argv)>3 else CS_MODE_ARM)
