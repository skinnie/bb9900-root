#!/usr/bin/env python3 -Iu
"""Deep RE of BbDevMgr.exe — decode auth wire format.

Goal: find the exact byte layout of AUTH_CHALLENGE and AUTH_RESPONSE
so we can implement the handshake in Python.

PE layout:
  .text   VA 0x401000  file 0x1000
  .rdata  VA 0x456000  file 0x56000
  .data   VA 0x471000  file 0x71000

Key functions from prior analysis:
  Crypto:   0x40E7E4 — 0x40EF28
  Dispatch: 0x4173E6 (reads opcode from [ebx+0x78], calls [opcode*4+0x4801EC])
  Connect:  0x4172C9
"""
import struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

with open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/BbDevMgr.exe', 'rb') as f:
    PE = f.read()

IMAGE_BASE = 0x400000

def va2off(va):
    rva = va - IMAGE_BASE
    if 0x1000 <= rva < 0x56000:   return rva - 0x1000 + 0x1000  # .text
    if 0x56000 <= rva < 0x71000:  return rva - 0x56000 + 0x56000  # .rdata
    if 0x71000 <= rva < 0x83000:  return rva - 0x71000 + 0x71000  # .data
    return rva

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
    instrs = list(md.disasm(code, va))
    for i in instrs:
        print(f'  {i.address:08X}  {i.mnemonic:8s} {i.op_str}')
    return instrs

# ============================================================
# 1. Find the opcode name table to verify opcode numbering
# ============================================================
print('=== Opcode Name Table (VA 0x471840) ===')
name_table_va = 0x471840
for i in range(30):
    ptr = u32_va(name_table_va + i*4)
    if 0x400000 < ptr < 0x490000:
        name = read_str(ptr)
        print(f'  [{i:2d}] 0x{ptr:08X} = "{name}"')
    else:
        print(f'  [{i:2d}] 0x{ptr:08X} = (not a string)')

# ============================================================
# 2. Disassemble the dispatch function at 0x4173E6
# ============================================================
disasm(0x4173E6, 128, 'Dispatch (vtable[8])')

# ============================================================
# 3. Disassemble the Connect function at 0x4172C9
# ============================================================
disasm(0x4172C9, 256, 'Connect (vtable[7])')

# ============================================================
# 4. Crypto functions
# ============================================================
# CryptGenKey wrapper
disasm(0x40E959, 128, 'CryptGenKey + ExportKey')

# CryptEncrypt wrapper
disasm(0x40E7E4, 80, 'CryptEncrypt wrapper')

# CryptDecrypt wrapper
disasm(0x40E813, 80, 'CryptDecrypt wrapper')

# Key import
disasm(0x40E842, 200, 'CryptImportKey area')

# ============================================================
# 5. Find AUTH_CHALLENGE handler (opcode 10)
# ============================================================
# The dispatch table at 0x4801EC is in BSS (runtime), so we can't read it directly.
# But we can find xrefs to the opcode names and trace back to handlers.
#
# Alternative: search for functions that call CryptImportKey (importing device's key)
# and CryptExportKey (sending our key) — those are the auth handlers.

# Search .text for CALL [IAT entries]
# CryptImportKey IAT = 0x456004
# CryptExportKey IAT = 0x45607C
# CryptGenKey IAT = 0x456000
# CryptEncrypt IAT = 0x45600C
# CryptDecrypt IAT = 0x456008

print('\n=== Searching for crypto call sites ===')
TEXT_START = 0x401000
TEXT_SIZE = 0x54AA9
text_data = read_va(TEXT_START, TEXT_SIZE)

iat_entries = {
    'CryptGenKey':    0x456000,
    'CryptImportKey': 0x456004,
    'CryptDecrypt':   0x456008,
    'CryptEncrypt':   0x45600C,
    'CryptExportKey': 0x45607C,
    'CryptGenRandom': 0x456078,
    'CryptGetKeyParam': 0x456040,
}

for name, iat_va in iat_entries.items():
    # Search for FF 15 [iat_va LE] (CALL DWORD PTR [iat_va])
    pattern = b'\xFF\x15' + struct.pack('<I', iat_va)
    off = 0
    sites = []
    while True:
        idx = text_data.find(pattern, off)
        if idx < 0: break
        sites.append(TEXT_START + idx)
        off = idx + 1
    if sites:
        print(f'  {name}: {len(sites)} call(s) at {", ".join("0x%X" % s for s in sites)}')

# ============================================================
# 6. Disassemble around each CryptImportKey call site
#    (this is where the device's public key is received)
# ============================================================
pattern_import = b'\xFF\x15' + struct.pack('<I', 0x456004)
off = 0
import_sites = []
while True:
    idx = text_data.find(pattern_import, off)
    if idx < 0: break
    import_sites.append(TEXT_START + idx)
    off = idx + 1

for site in import_sites:
    disasm(site - 64, 160, f'CryptImportKey caller (call at 0x{site:08X})')

# ============================================================
# 7. Disassemble around CryptExportKey calls
#    (this is where we send our public key to device)
# ============================================================
pattern_export = b'\xFF\x15' + struct.pack('<I', 0x45607C)
off = 0
export_sites = []
while True:
    idx = text_data.find(pattern_export, off)
    if idx < 0: break
    export_sites.append(TEXT_START + idx)
    off = idx + 1

for site in export_sites:
    disasm(site - 64, 160, f'CryptExportKey caller (call at 0x{site:08X})')

# ============================================================
# 8. Find "channel" and auth-related strings in .rdata
# ============================================================
print('\n=== Auth-related strings ===')
rdata = read_va(0x456000, 0x1A42C)
for keyword in [b'challenge', b'Challenge', b'CHALLENGE', b'auth', b'Auth', b'AUTH',
                b'password', b'Password', b'channel', b'Channel', b'handshake', b'Handshake',
                b'BootImage', b'loader', b'Loader', b'NvStore', b'RIMDevice',
                b'encrypt', b'Encrypt', b'decrypt', b'Decrypt', b'key', b'Key',
                b'public', b'Public', b'PUBLICKEYBLOB']:
    off = 0
    while True:
        idx = rdata.find(keyword, off)
        if idx < 0: break
        # Read surrounding string
        str_start = idx
        while str_start > 0 and rdata[str_start-1] >= 0x20 and rdata[str_start-1] < 0x7F:
            str_start -= 1
        str_end = idx + len(keyword)
        while str_end < len(rdata) and rdata[str_end] >= 0x20 and rdata[str_end] < 0x7F:
            str_end += 1
        s = rdata[str_start:str_end].decode('ascii', errors='replace')
        va = 0x456000 + str_start
        if len(s) > 3:
            print(f'  0x{va:08X}: "{s}"')
        off = idx + 1

# ============================================================
# 9. Search .data section for auth strings too
# ============================================================
print('\n=== Auth strings in .data ===')
data_sec = read_va(0x471000, 0x0F000)
for keyword in [b'channel', b'Channel', b'auth', b'Auth', b'password', b'Password',
                b'RIMDevice', b'loader', b'Loader', b'BootImage', b'handshake']:
    off = 0
    while True:
        idx = data_sec.find(keyword, off)
        if idx < 0: break
        str_start = idx
        while str_start > 0 and data_sec[str_start-1] >= 0x20 and data_sec[str_start-1] < 0x7F:
            str_start -= 1
        str_end = idx + len(keyword)
        while str_end < len(data_sec) and data_sec[str_end] >= 0x20 and data_sec[str_end] < 0x7F:
            str_end += 1
        s = data_sec[str_start:str_end].decode('ascii', errors='replace')
        va = 0x471000 + str_start
        if len(s) > 3:
            print(f'  0x{va:08X}: "{s}"')
        off = idx + 1

print('\nDONE')
