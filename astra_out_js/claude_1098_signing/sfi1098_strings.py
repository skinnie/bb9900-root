#!/usr/bin/env python3
"""Simple 1098 SFI signing/secure string and xref locator.

VA mapping for the first SFI code/load block:
    VA = 0x40000000 + (file_offset - 0x14)
"""
import re, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

SFI = 'firmware/UMTS/rim0x07001204.sfi'
HDR = 0x14

def f2v(o): return 0x40000000 + o - HDR
def v2f(v): return v - 0x40000000 + HDR

def arm_adr_refs(data, target_va, lo=0x40188000, hi=0x40210000):
    refs = []
    for v in range(lo, hi, 4):
        o = v2f(v)
        if o < 0 or o + 4 > len(data): break
        w = struct.unpack('<I', data[o:o+4])[0]
        # ARM data-processing immediate ADD/SUB with Rn=15 (PC)
        if (w & 0x0E000000) == 0x02000000 and ((w >> 21) & 0xF) in (2, 4) and ((w >> 16) & 0xF) == 15:
            imm = w & 0xFFF
            rot = ((w >> 8) & 0xF) * 2
            val = ((imm >> rot) | (imm << (32 - rot))) & 0xffffffff if rot else imm
            if ((w >> 21) & 0xF) == 4:
                tgt = (v + 8 + val) & 0xffffffff
            else:
                tgt = (v + 8 - val) & 0xffffffff
            if tgt == target_va:
                refs.append((v, 'sub' if ((w >> 21) & 0xF) == 2 else 'add', imm))
    return refs

STRINGS = [
    b'JVM: secure %d(%d)',
    b'JVM: secure dev=%d app=%d',
    b'%s Ce_CodeSigning_verify failed',
    b'%s%s(%d) hash missing',
    b'%s%s(%d) Ce_CodeSigning_verify failed',
    b'%s%s(%d) no sig from 0x%x',
    b'verifying hashes',
    b'hashes verified',
    b'hashes verification failed!',
    b'bootstrap module not signed by RIM',
    b"Module '%s' attempts to access a secure API",
    b'%s%s(%d) verifySigsBeforeLoad failed',
    b'%s%s(%d) invalid sig for 0x%x',
    b'good CRC', b'bad CRC', b'no CRC',
    b'3rd party app install not allowed',
    b'no sig from 0x33',
    b'unable to find public key for module',
    b'cannot reference',
]

def main():
    data = open(SFI, 'rb').read()
    print(f'SFI {SFI} size=0x{len(data):x} ({len(data)} B)')
    print('mapping block1: VA = 0x40000000 + file_off - 0x14\n')
    for s in STRINGS:
        offs = [m.start() for m in re.finditer(re.escape(s), data)]
        if not offs:
            print(f'MISSING {s!r}')
            continue
        for o in offs[:3]:
            va = f2v(o)
            print(f'{s.decode("latin1")!r}')
            print(f'    file=0x{o:x} va=0x{va:08x}')
            if 0x40188000 <= va < 0x40210000:
                refs = arm_adr_refs(data, va)
                for v, mnem, imm in refs[:5]:
                    print(f'    xref va=0x{v:08x} file=0x{v2f(v):x} {mnem} pc,#0x{imm:x}')

if __name__ == '__main__':
    main()
