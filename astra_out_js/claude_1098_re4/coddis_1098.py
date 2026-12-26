#!/usr/bin/env python3
"""Disassembler for 1098 net_rim_crypto-10 code"""
import re, struct, sys
from pathlib import Path

ROOT = Path('/tmp/opencode/analysis_backup')
OPNAMES = re.findall(r'"([^"]*)"', re.search(r'opcodes\[\]\s*=\s*\{(.*?)\};', (ROOT/'coddec/src/net/rim/tools/compiler/vm/Opcodes.java').read_text(), re.S).group(1))
SIZES = [int(x) for x in re.findall(r'-?\d+', re.search(r'_sizes\[\]\s*=\s*\{(.*?)\};', (ROOT/'coddec/src/net/rim/tools/compiler/vm/OpcodeSize.java').read_text(), re.S).group(1))]
OP = {n: i for i, n in enumerate(OPNAMES)}

def s8(v): return v - 256 if v >= 128 else v
def s16(v): return v - 65536 if v >= 32768 else v

def decode_insns(code, start, end):
    p = start
    out = []
    while p < end:
        op = code[p]
        name = OPNAMES[op] if op < len(OPNAMES) else f'op{op:02x}'
        if name == 'tableswitch':
            cnt = struct.unpack_from('<H', code, p + 1)[0]
            default = struct.unpack_from('<i', code, p + 3)[0]
            base = p + 7
            targets = []
            for i in range(cnt):
                v = struct.unpack_from('<h', code, base + 2 * i)[0]
                targets.append(base + 2 * i + v)
            sz = 7 + 2 * cnt
            out.append((p, sz, op, name, {'count': cnt, 'default': default, 'targets': targets}))
            p += sz
            continue
        if name in ('lookupswitch_short', 'lookupswitch'):
            short = name.endswith('_short')
            cnt = struct.unpack_from('<H', code, p + 1)[0]
            pos = p + 3
            base = pos
            pairs = []
            for i in range(cnt):
                if short:
                    key = struct.unpack_from('<h', code, pos)[0]
                    pos += 2
                    base += 2
                else:
                    key = struct.unpack_from('<i', code, pos)[0]
                    pos += 4
                    base += 4
                v = struct.unpack_from('<h', code, pos)[0]
                pos += 2
                target = base + v
                pairs.append((key, target))
                base += 2
            v = struct.unpack_from('<h', code, pos)[0]
            pos += 2
            default = base + v
            sz = pos - p
            out.append((p, sz, op, name, {'count': cnt, 'default': default, 'pairs': pairs}))
            p += sz
            continue
        sz = SIZES[op] if op < len(SIZES) else 1
        if sz <= 0:
            out.append((p, 1, op, name, {'bad': True}))
            p += 1
            continue
        raw = code[p:p + sz]
        out.append((p, sz, op, name, {'raw': raw}))
        p += sz
    return out


if __name__ == '__main__':
    # Use 1098 code
    code = open('/tmp/opencode/claude_1098/net_rim_crypto-10_1098_code.bin', 'rb').read()
    a = int(sys.argv[1], 0)
    b = int(sys.argv[2], 0)
    ins = decode_insns(code, a, b)
    for p, sz, op, name, d in ins:
        raw = code[p:p + sz]
        ex = ''
        if name == 'tableswitch':
            ex = f"cnt={d['count']} targets={[hex(x) for x in d['targets']]}"
        elif name in ('lookupswitch_short', 'lookupswitch'):
            ex = f"cnt={d['count']} def={hex(d['default'])} pairs={[(hex(k), hex(t)) for k, t in d['pairs'][:20]]}"
        elif name == 'invokevirtual_short':
            ex = f"slot={raw[1] >> 2} argc={(raw[1] & 3) + 1}"
        elif name in ('new_lib', 'instanceof_lib', 'checkcast_lib'):
            ex = f"mod={raw[1]:02x} cls={raw[2]:02x}"
        elif name in ('invokenonvirtual_lib', 'invokespecial_lib'):
            ex = f"mod={raw[1]:02x} rout={int.from_bytes(raw[2:4], 'little'):04x} parm={raw[4]}"
        elif name == 'invokestatic_lib':
            ex = f"mod={raw[1]:02x} cls={raw[2]:02x} rout={int.from_bytes(raw[3:5], 'little'):04x}"
        elif name in ('invokevirtual', 'invokenonvirtual', 'invokespecial', 'invokestatic'):
            ex = f"op1={int.from_bytes(raw[1:3], 'little'):04x}/{raw[1:3].hex()} parm/arg={raw[3]:02x}" if sz == 4 else ''
        elif name in ('if_icmpeq', 'if_icmpne', 'if_icmplt', 'if_icmpge', 'if_icmpgt', 'if_icmple', 'ifeq', 'ifne', 'iflt', 'ifge', 'ifgt', 'ifle', 'ifnull', 'ifnonnull', 'goto'):
            if sz == 2:
                ex = f'-> {p + 1 + s8(raw[1]):04x}'
            elif sz == 3:
                ex = f'-> {p + 1 + s16(int.from_bytes(raw[1:3], "little")):04x}'
        elif name == 'goto_w':
            if sz == 3:
                ex = f'-> {p + 1 + s16(int.from_bytes(raw[1:3], "little")):04x}'
            elif sz == 5:
                ex = f'-> {p + 1 + struct.unpack_from("<i", raw, 1)[0]:04x}'
        elif name in ('getfield', 'putfield', 'getstatic', 'putstatic', 'aload_0_getfield', 'putfield_return', 'lgetfield', 'lputfield', 'getstatic_lib', 'putstatic_lib'):
            ex = f' fld={raw[1] if len(raw) > 1 else 0}'
        print(f'{p:04x}: {raw.hex():<22} {name:<22} {ex}')
