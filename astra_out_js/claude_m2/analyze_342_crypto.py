#!/usr/bin/env python3
"""Analyze 342 crypto module to find AES-related class ordinals and methods."""
import struct
import sys
from pathlib import Path

# 342 net_rim_crypto-10 module binaries
CODE_PATH = Path('/tmp/opencode/analysis_backup/tls342/net_rim_crypto-10_342_code.bin')
DATA_PATH = Path('/tmp/opencode/analysis_backup/tls342/net_rim_crypto-10_342_data.bin')

# Decode table from dis342
ROOT = Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
import re
src = (Path('/tmp/opencode/analysis_backup/dis342.py')).read_text()
m = re.search(r'DECODE = \[(.*?)\]', src, re.S)
ns = {}
exec('DECODE=[' + m.group(1) + ']', ns)
DECODE = ns['DECODE']

def dec(raw, off):
    """Decode compressed string from data section."""
    out = []
    i = off
    while True:
        if i >= len(raw):
            raise IndexError(hex(off))
        b = raw[i]
        if b == 0:
            return ''.join(out)
        if b == 0xff:
            i += 1
            out.append(chr(raw[i]))
            i += 1
        else:
            out.append(DECODE[b])
            i += 1

def analyze_342_crypto10():
    code = CODE_PATH.read_bytes()
    data = DATA_PATH.read_bytes()

    # Parse module header from data section
    # Class count at offset 5
    nclass = data[5]
    print(f"net_rim_crypto-10 (342): {nclass} classes")
    print(f"Code size: {len(code)} bytes, Data size: {len(data)} bytes")
    print()

    # Class pointers start at offset 52
    class_ptrs = []
    for i in range(nclass):
        ptr = struct.unpack_from('<H', data, 52 + 2*i)[0]
        class_ptrs.append(ptr)

    # Parse each class
    for ordinal, off in enumerate(class_ptrs):
        try:
            # Class descriptor structure:
            # +0x00: package name offset (u16)
            # +0x02: class name offset (u16)
            # +0x12: code_start (u16)
            # +0x14: code_end (u16)
            # +0x16: attrs (u16)
            # +0x18: virtual_table_offset (u16)
            # +0x1a: nonvirtual_table_offset (u16)
            # +0x1c: static_table_offset (u16)
            # +0x1e: fields_offset (u16)

            pkg_off = struct.unpack_from('<H', data, off)[0]
            cls_off = struct.unpack_from('<H', data, off + 2)[0]
            code_start = struct.unpack_from('<H', data, off + 0x12)[0]
            code_end = struct.unpack_from('<H', data, off + 0x14)[0]

            vrt = struct.unpack_from('<H', data, off + 0x18)[0]
            nvrt = struct.unpack_from('<H', data, off + 0x1a)[0]
            srt = struct.unpack_from('<H', data, off + 0x1c)[0]
            flds = struct.unpack_from('<H', data, off + 0x1e)[0]

            pkg = dec(data, pkg_off) if pkg_off < len(data) else '<err>'
            cls = dec(data, cls_off) if cls_off < len(data) else '<err>'

            # Show all classes
            if True:
                print(f"#{ordinal:02d} {pkg}.{cls}")
                print(f"    code: 0x{code_start:04x}-0x{code_end:04x} ({code_end-code_start} bytes)")
                print(f"    tables: vrt={vrt:#x} nvrt={nvrt:#x} srt={srt:#x} flds={flds:#x}")

                # Count methods
                n_virt = (nvrt - vrt) // 2
                n_nonvirt = (srt - nvrt) // 2
                n_static = (flds - srt) // 2
                print(f"    methods: {n_virt} virtual, {n_nonvirt} nonvirtual, {n_static} static")
                print()

        except Exception as e:
            print(f"#{ordinal}: Error - {e}")

def find_string_refs(data, search):
    """Find compressed string references."""
    results = []
    for i in range(len(data) - len(search)):
        try:
            s = dec(data, i)
            if search.lower() in s.lower():
                results.append((i, s))
        except:
            pass
    return results

if __name__ == '__main__':
    analyze_342_crypto10()
