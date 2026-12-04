#!/usr/bin/env python3 -u
"""Analyze tablet.dll — the BBBI communication plugin for BbDevMgr.

This DLL exports BbHostCommStart, BbHostCommStop, BbHostCommSend.
It implements the actual channel protocol and authentication.
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

with open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tablet.dll', 'rb') as f:
    PE = f.read()

print(f'File size: {len(PE)} bytes')

# Parse PE headers
e_lfanew = struct.unpack_from('<I', PE, 0x3C)[0]
pe_sig = PE[e_lfanew:e_lfanew+4]
print(f'PE signature at 0x{e_lfanew:X}: {pe_sig}')

coff_off = e_lfanew + 4
num_sections = struct.unpack_from('<H', PE, coff_off + 2)[0]
opt_off = coff_off + 20
image_base = struct.unpack_from('<I', PE, opt_off + 28)[0]
print(f'Image base: 0x{image_base:08X}')
print(f'Sections: {num_sections}')

# Parse sections
sec_off = opt_off + struct.unpack_from('<H', PE, coff_off + 16)[0]
sections = []
for i in range(num_sections):
    s = sec_off + i * 40
    name = PE[s:s+8].rstrip(b'\x00').decode('ascii', errors='replace')
    vsize = struct.unpack_from('<I', PE, s+8)[0]
    rva = struct.unpack_from('<I', PE, s+12)[0]
    raw_size = struct.unpack_from('<I', PE, s+16)[0]
    raw_off = struct.unpack_from('<I', PE, s+20)[0]
    sections.append((name, rva, vsize, raw_off, raw_size))
    print(f'  {name:8s} VA=0x{image_base+rva:08X} size=0x{vsize:X} raw=0x{raw_off:X}+0x{raw_size:X}')

def rva2off(rva):
    for name, s_rva, vsize, raw_off, raw_size in sections:
        if s_rva <= rva < s_rva + raw_size:
            return raw_off + (rva - s_rva)
    return rva

def va2off(va):
    return rva2off(va - image_base)

def read_va(va, size):
    off = va2off(va)
    return PE[off:off+size]

def u32_va(va):
    return struct.unpack_from('<I', PE, va2off(va))[0]

def read_str(va, maxlen=200):
    off = va2off(va)
    end = PE.index(b'\x00', off, off+maxlen) if b'\x00' in PE[off:off+maxlen] else off+maxlen
    return PE[off:end].decode('ascii', errors='replace')

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm(va, size=256, label=''):
    off = va2off(va)
    code = PE[off:off+size]
    if label: print(f'\n=== {label} (VA 0x{va:08X}) ===')
    for i in md.disasm(code, va):
        print(f'  {i.address:08X}  {i.mnemonic:8s} {i.op_str}')

# ============================================================
# 1. Parse export directory
# ============================================================
print('\n=== Exports ===')
export_rva = struct.unpack_from('<I', PE, opt_off + 96)[0]
if export_rva:
    exp_off = rva2off(export_rva)
    num_funcs = struct.unpack_from('<I', PE, exp_off + 20)[0]
    num_names = struct.unpack_from('<I', PE, exp_off + 24)[0]
    funcs_rva = struct.unpack_from('<I', PE, exp_off + 28)[0]
    names_rva = struct.unpack_from('<I', PE, exp_off + 32)[0]
    ords_rva = struct.unpack_from('<I', PE, exp_off + 36)[0]
    name_rva = struct.unpack_from('<I', PE, exp_off + 12)[0]
    dll_name = read_str(image_base + name_rva)
    print(f'  DLL name: {dll_name}')
    print(f'  Functions: {num_funcs}, Names: {num_names}')

    for i in range(num_names):
        name_ptr_rva = struct.unpack_from('<I', PE, rva2off(names_rva) + i*4)[0]
        ordinal = struct.unpack_from('<H', PE, rva2off(ords_rva) + i*2)[0]
        func_rva = struct.unpack_from('<I', PE, rva2off(funcs_rva) + ordinal*4)[0]
        func_va = image_base + func_rva
        name = read_str(image_base + name_ptr_rva)
        print(f'  [{ordinal}] {name} → VA 0x{func_va:08X}')

# ============================================================
# 2. Parse import directory to understand dependencies
# ============================================================
print('\n=== Imports ===')
import_rva = struct.unpack_from('<I', PE, opt_off + 104)[0]
if import_rva:
    imp_off = rva2off(import_rva)
    while True:
        ilt_rva = struct.unpack_from('<I', PE, imp_off)[0]
        name_rva = struct.unpack_from('<I', PE, imp_off + 12)[0]
        if name_rva == 0:
            break
        dll_name = read_str(image_base + name_rva)
        # Count imports
        count = 0
        if ilt_rva:
            toff = rva2off(ilt_rva)
            while struct.unpack_from('<I', PE, toff)[0] != 0:
                count += 1
                toff += 4
        print(f'  {dll_name}: {count} imports')

        # For interesting DLLs, list imports
        if 'crypt' in dll_name.lower() or 'ws2' in dll_name.lower():
            toff = rva2off(ilt_rva)
            while True:
                entry = struct.unpack_from('<I', PE, toff)[0]
                if entry == 0: break
                if entry & 0x80000000:
                    print(f'    ordinal {entry & 0xFFFF}')
                else:
                    imp_name = read_str(image_base + entry + 2)
                    print(f'    {imp_name}')
                toff += 4
        imp_off += 20

# ============================================================
# 3. Search for channel/auth related strings
# ============================================================
print('\n=== Interesting strings ===')
for sec_name, rva, vsize, raw_off, raw_size in sections:
    if sec_name in ('.rdata', '.data', '.text'):
        data = PE[raw_off:raw_off+raw_size]
        for keyword in [b'channel', b'Channel', b'CHANNEL', b'auth', b'Auth',
                        b'challenge', b'Challenge', b'password', b'Password',
                        b'RIMDevice', b'loader', b'Loader', b'BootImage',
                        b'encrypt', b'decrypt', b'key', b'Key', b'PUBLICKEYBLOB',
                        b'handshake', b'NvStore', b'BbHost', b'HostComm',
                        b'tablet', b'Tablet', b'BBBI', b'crypto', b'Crypto',
                        b'RSA', b'PKCS', b'session']:
            off = 0
            while True:
                idx = data.find(keyword, off)
                if idx < 0: break
                str_start = idx
                while str_start > 0 and data[str_start-1] >= 0x20 and data[str_start-1] < 0x7F:
                    str_start -= 1
                str_end = idx + len(keyword)
                while str_end < len(data) and data[str_end] >= 0x20 and data[str_end] < 0x7F:
                    str_end += 1
                s = data[str_start:str_end].decode('ascii', errors='replace')
                if len(s) > 4:
                    va = image_base + rva + str_start
                    print(f'  [{sec_name}] 0x{va:08X}: "{s}"')
                off = idx + 1

print('\nDONE')
