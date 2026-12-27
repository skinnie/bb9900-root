#!/usr/bin/env python3
"""Find ARM/Thumb PC-relative refs to strings in the 1098 SFI (VA = 0x40000000 + off - 0x14)."""
import sys, struct
from capstone import *

SFI = 'firmware/UMTS/rim0x07001204.sfi'
HDR = 0x14
def f2v(o): return 0x40000000 + o - HDR
def v2f(v): return v - 0x40000000 + HDR

def find_xrefs(data, target_va, start_va=0x40188000, end_va=0x40200000):
    out=[]
    # ARM scan: decode 4 bytes at every 4-aligned address (VA aligned)
    md32 = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md32.detail = True
    md16 = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md16.detail = True
    for v in range(start_va, end_va, 4):
        o = v2f(v)
        if o+4 > len(data): break
        # ARM ADR / ADD/SUB pc
        insn = list(md32.disasm(data[o:o+4], v, 1))
        if insn:
            i=insn[0]
            if i.mnemonic in ('add','sub') and 'pc' in i.op_str and '#' in i.op_str:
                try:
                    # parse: rX, pc, #imm
                    parts=[p.strip() for p in i.op_str.split(',')]
                    imm=int(parts[2].lstrip('#'),0)
                    tgt=(v+8)+imm if i.mnemonic=='add' else (v+8)-imm
                    if tgt==target_va:
                        out.append((v,'arm',i.mnemonic,i.op_str))
                except Exception: pass
            # LDR literal to pointer table? skip
    # Thumb ADR: 16-bit 0xA000-0xA7FF (add pc), 0xA800-0xAFFF (sub? actually sub sp); 32-bit T1/T2
    for v in range(start_va, end_va, 2):
        o=v2f(v)
        if o+4>len(data): break
        hw=struct.unpack('<H',data[o:o+2])[0]
        if (hw & 0xF800)==0xA000:
            imm=(hw & 0x7FF)<<2
            tgt=((v+4)&~3)+imm
            if tgt==target_va: out.append((v,'thumb16','add','adr pc'))
    return out

if __name__=='__main__':
    data=open(SFI,'rb').read()
    names = sys.argv[1:] or ['JVM: secure %d(%d)','JVM: secure dev=%d app=%d',
        '%s Ce_CodeSigning_verify failed','%s%s(%d) hash missing',
        '%s%s(%d) Ce_CodeSigning_verify failed','%s%s(%d) no sig from 0x%x',
        'verifying hashes','hashes verified','hashes verification failed!',
        'bootstrap module not signed by RIM',"Module '%s' attempts to access a secure API",
        '%s%s(%d) verifySigsBeforeLoad failed','%s%s(%d) invalid sig for 0x%x',
        'good CRC','bad CRC','no CRC','secure device']
    for n in names:
        b=n.encode()
        o=data.find(b)
        if o<0: print('MISSING',n); continue
        va=f2v(o)
        print(f'STRING {n!r} file={hex(o)} va={hex(va)}')
        x=find_xrefs(data,va)
        for (v,mode,mn,os_) in x[:10]:
            print(f'   ref va={hex(v)} file={hex(v2f(v))} {mode} {mn} {os_}')
