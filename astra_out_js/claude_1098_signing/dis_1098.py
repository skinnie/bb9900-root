#!/usr/bin/env python3
"""Disassemble a VA range of the 1098 SFI with capstone, annotate ADR string targets and BL targets."""
import sys, struct
from capstone import *
SFI='firmware/UMTS/rim0x07001204.sfi'; HDR=0x14
def v2f(v): return v-0x40000000+HDR
def f2v(o): return 0x40000000+o-HDR
data=open(SFI,'rb').read()

def read_cstr(va):
    o=v2f(va)
    if o<0 or o>=len(data): return None
    e=data.find(b'\0',o,o+160)
    if e<0: return None
    b=data[o:e]
    if len(b)>=2 and all(32<=c<127 or c in (9,10,13) for c in b):
        return b.decode('ascii','replace')
    return None

def dis(start, end, mode=CS_MODE_ARM):
    md=Cs(CS_ARCH_ARM, mode); md.detail=True
    o=v2f(start); buf=data[o:v2f(end)]
    for ins in md.disasm(buf, start):
        notes=''
        # ADR-like add/sub reg, pc, #imm
        if ins.mnemonic in ('add','sub') and ', pc,' in ins.op_str and '#0x' in ins.op_str:
            try:
                parts=[p.strip() for p in ins.op_str.split(',')]
                imm=int(parts[2].split('#')[1],0)
                tgt=(ins.address+8)+imm if ins.mnemonic=='add' else (ins.address+8)-imm
                s=read_cstr(tgt)
                notes=f'  ; -> {hex(tgt)} {s!r}' if s else f'  ; -> {hex(tgt)}'
            except Exception: pass
        if ins.mnemonic in ('bl','b','blx','bx') and '#' in ins.op_str:
            try:
                tgt=int(ins.op_str.split('#')[1],0)
                s=read_cstr(tgt)
                notes=f'  ; target {hex(tgt)}' + (f' {s!r}' if s else '')
            except Exception: pass
        print(f'{ins.address:08x}: {ins.bytes.hex():<8} {ins.mnemonic:<8} {ins.op_str}{notes}')

if __name__=='__main__':
    a=int(sys.argv[1],0); b=int(sys.argv[2],0)
    mode=CS_MODE_THUMB if len(sys.argv)>3 and sys.argv[3]=='thumb' else CS_MODE_ARM
    dis(a,b,mode)
