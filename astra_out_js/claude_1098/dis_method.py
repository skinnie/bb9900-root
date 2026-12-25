#!/usr/bin/env python3
"""Resolve class/method -> [start,end) from layout JSON and disassemble via coddis_1098."""
import json, sys, re, struct
from pathlib import Path

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE))
from coddis_1098 import decode_insns, OPNAMES, s8, s16

LAYOUT = json.load(open(BASE/'tls1098_layout_full.json'))
CODE = open(BASE/'net_rim_crypto-10_1098_code.bin','rb').read()

# Build flat list of (abs_start, class, method, kind) sorted
entries=[]
for cl in LAYOUT['classes']:
    for m in cl['methods']:
        entries.append((m['code_offset'], cl.get('class'), m['name'], m['kind']))
entries.sort()
starts=[e[0] for e in entries]

def find(classname, methodname, kind=None):
    res=[]
    for i,(a,c,m,k) in enumerate(entries):
        if c==classname and m==methodname and (kind is None or k==kind):
            end = entries[i+1][0] if i+1<len(entries) else len(CODE)
            res.append((a,end,c,m,k))
    return res

def fmt(a,b,label=''):
    print(f"\n===== {label}  [{a:#06x}..{b:#06x}] =====")
    ins=decode_insns(CODE,a,b)
    for p,sz,op,name,d in ins:
        raw=CODE[p:p+sz]
        ex=''
        if name=='tableswitch':
            ex=f"cnt={d['count']} def_off={d['default']} targets={[hex(x) for x in d['targets']]}"
        elif name in ('lookupswitch','lookupswitch_short'):
            ex=f"cnt={d['count']} def={d['default']:#x} pairs={[(hex(k),hex(t)) for k,t in d['pairs']]}"
        elif name in ('if_icmpeq','if_icmpne','if_icmplt','if_icmpge','if_icmpgt','if_icmple','ifeq','ifne','iflt','ifge','ifgt','ifle','ifnull','ifnonnull','goto'):
            if sz==2: ex=f'-> {p+1+s8(raw[1]):#06x}'
            elif sz==3: ex=f'-> {p+1+s16(int.from_bytes(raw[1:3],"little")):#06x}'
        elif name=='goto_w':
            if sz==3: ex=f'-> {p+1+s16(int.from_bytes(raw[1:3],"little")):#06x}'
            elif sz==5: ex=f'-> {p+1+struct.unpack_from("<i",raw,1)[0]:#06x}'
        elif name in ('new_lib','instanceof_lib','checkcast_lib'):
            ex=f"mod={raw[1]:02x} cls={raw[2]:02x}"
        elif name in ('invokenonvirtual_lib','invokespecial_lib'):
            ex=f"mod={raw[1]:02x} rout={int.from_bytes(raw[2:4],'little'):04x} parm={raw[4] if sz>4 else '?'}"
        elif name=='invokestatic_lib':
            ex=f"mod={raw[1]:02x} cls={raw[2]:02x} rout={int.from_bytes(raw[3:5],'little'):04x}"
        elif name in ('bipush','sipush','ldc','ldc_w'):
            ex=f"imm={int.from_bytes(raw[1:],'little')}"
        print(f'  {p:#06x}: {raw.hex():<20} {name:<22} {ex}')

if __name__=='__main__':
    import argparse
    for cn,mn in [(sys.argv[i],sys.argv[i+1]) for i in range(1,len(sys.argv),2)]:
        for a,b,c,m,k in find(cn,mn):
            fmt(a,b,f'{c}.{m} ({k})')
