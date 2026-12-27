#!/usr/bin/env python3
"""Find ARM BL/BLX callers of target VA(s) in the 1098 SFI block1 (0x40000000..0x41c9f142)."""
import sys, struct
SFI='firmware/UMTS/rim0x07001204.sfi'; HDR=0x14
d=open(SFI,'rb').read()
def v2f(v): return v-0x40000000+HDR
def scan(target, lo=0x40000000, hi=0x41c9f140):
    out=[]
    for a in range(lo & ~3, hi, 4):
        o=v2f(a)
        if o<0 or o+4>len(d): break
        w=struct.unpack('<I',d[o:o+4])[0]
        # ARM BL/BLX immediate: cond=1110? or 1111? bits 27-25=101
        if (w>>25)&7==5 and (w>>28) in (0xe,0xf):
            # BL: cond 1110, bits27-24 = 1011; BLX: cond 1111, bits27-24=101? distinguish via bit24 H
            imm=w & 0xFFFFFF
            if imm & 0x800000: imm -= 0x1000000
            tgt=(a+8)+(imm<<2)
            if (w>>28)==0xf: tgt += ((w>>24)&1)<<1
            if tgt==target: out.append((a,'BLX' if (w>>28)==0xf else 'BL'))
    return out
if __name__=='__main__':
    for t in sys.argv[1:]:
        tv=int(t,0)
        for a,k in scan(tv): print(f'{k} {hex(a)} -> {hex(tv)}')
