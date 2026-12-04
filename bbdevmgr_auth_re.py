#!/usr/bin/env python3 -u
"""Trace BbDevMgr auth handlers — find the wire format.

The dispatch table at 0x4801EC is BSS (populated at runtime).
Strategy: find all functions that WRITE to that table, then follow
the handler addresses to understand what AUTH_CHALLENGE does and
what AUTH_RESPONSE sends back.

Also: trace the full CryptGenKey → CryptExportKey flow to understand
the PUBLICKEYBLOB format sent to the device.
"""
import struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

with open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/BbDevMgr.exe', 'rb') as f:
    PE = f.read()

IMAGE_BASE = 0x400000

def va2off(va):
    rva = va - IMAGE_BASE
    if 0x1000 <= rva < 0x56000:   return rva
    if 0x56000 <= rva < 0x71000:  return rva
    if 0x71000 <= rva < 0x83000:  return rva
    return rva

def read_va(va, size):
    return PE[va2off(va):va2off(va)+size]

def u32_va(va):
    return struct.unpack_from('<I', PE, va2off(va))[0]

def read_str(va, maxlen=200):
    off = va2off(va)
    end = PE.index(b'\x00', off, off+maxlen) if b'\x00' in PE[off:off+maxlen] else off+maxlen
    return PE[off:end].decode('ascii', errors='replace')

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_range(start_va, end_va, label=''):
    size = end_va - start_va
    off = va2off(start_va)
    code = PE[off:off+size]
    if label: print(f'\n=== {label} ===')
    for i in md.disasm(code, start_va):
        print(f'  {i.address:08X}  {i.mnemonic:8s} {i.op_str}')

def disasm(va, size=256, label=''):
    off = va2off(va)
    code = PE[off:off+size]
    if label: print(f'\n=== {label} (VA 0x{va:08X}) ===')
    instrs = []
    for i in md.disasm(code, va):
        print(f'  {i.address:08X}  {i.mnemonic:8s} {i.op_str}')
        instrs.append(i)
    return instrs

TEXT_START = 0x401000
TEXT_SIZE = 0x54AA9
text_data = read_va(TEXT_START, TEXT_SIZE)

# ============================================================
# 1. Find writes to dispatch table 0x4801EC
# ============================================================
print('=== Writes to dispatch table 0x4801EC ===')
# mov [addr], reg  or  mov [addr], imm
# Pattern: C7 05 EC 01 48 00 (mov dword ptr [0x4801EC], imm32)
# Or:      89 xx EC 01 48 00 (mov [0x4801EC+offset], reg)
# The table has 30 entries, so addresses 0x4801EC through 0x4801EC+29*4=0x480260

table_writes = []
for entry_idx in range(30):
    addr = 0x4801EC + entry_idx * 4
    addr_bytes = struct.pack('<I', addr)
    # Search for mov [addr], imm: C7 05 [addr] [imm32]
    pattern = b'\xC7\x05' + addr_bytes
    off = 0
    while True:
        idx = text_data.find(pattern, off)
        if idx < 0: break
        imm = struct.unpack_from('<I', text_data, idx+6)[0]
        site_va = TEXT_START + idx
        table_writes.append((entry_idx, site_va, imm))
        off = idx + 1

for idx, site, handler in sorted(table_writes):
    name_ptr = u32_va(0x471840 + idx*4)
    name = read_str(name_ptr) if 0x400000 < name_ptr < 0x490000 else '?'
    print(f'  [{idx:2d}] {name:30s} handler=0x{handler:08X}  (written at 0x{site:08X})')

# ============================================================
# 2. If no direct writes found, search for indexed writes
# ============================================================
if not table_writes:
    print('  No direct writes. Searching for lea/add patterns...')
    # mov [ecx+0x4801EC], eax  etc.
    # Try searching for the base address
    base_bytes = struct.pack('<I', 0x4801EC)
    off = 0
    while True:
        idx = text_data.find(base_bytes, off)
        if idx < 0: break
        ctx_start = max(0, idx - 4)
        ctx = text_data[ctx_start:idx+8]
        site_va = TEXT_START + idx
        print(f'  Ref to 0x4801EC at 0x{site_va:08X}: ...{ctx.hex()}...')
        off = idx + 1

# ============================================================
# 3. Disassemble the two CryptGenKey functions fully
# ============================================================
# First CryptGenKey call is in the function at ~0x40E959
# Let's find the function start by scanning backwards for a push ebp
print('\n=== Full key generation function ===')
disasm(0x40E959, 400, 'KeyGen function (from 0x40E959)')

# Second CryptGenKey at 0x40EC21
print('\n=== Second key generation (0x40EC21 context) ===')
disasm(0x40EB6B, 400, 'Auth handler (from 0x40EB6B)')

# ============================================================
# 4. Look for the function that SENDS AUTH_RESPONSE (opcode 11)
# ============================================================
# The send function writes opcode byte 0x0B (11) to a buffer
# Search for immediate value 0x0B being stored in a context with send
print('\n=== Looking for AUTH_RESPONSE send code ===')
# A simpler approach: search for references to the CHANNEL_AUTH_RESPONSE string
# at 0x457A78 and the event callback strings
resp_str_va = 0x457A78
resp_str_bytes = struct.pack('<I', resp_str_va)
off = 0
while True:
    idx = text_data.find(resp_str_bytes, off)
    if idx < 0: break
    site_va = TEXT_START + idx
    print(f'  Ref to "CHANNEL_AUTH_RESPONSE" at 0x{site_va:08X}')
    disasm(site_va - 32, 96)
    off = idx + 1

# Also check for CHALLENGEANSWER callback
answer_str = b'EVENT_CALLBACK_CHALLENGEANSWER'
off = 0
rdata = read_va(0x456000, 0x1A42C)
while True:
    idx = rdata.find(answer_str, off)
    if idx < 0: break
    str_va = 0x456000 + idx
    print(f'\n  String at 0x{str_va:08X}: "{answer_str.decode()}"')
    # Find refs to this string
    str_bytes = struct.pack('<I', str_va)
    toff = 0
    while True:
        tidx = text_data.find(str_bytes, toff)
        if tidx < 0: break
        ref_va = TEXT_START + tidx
        print(f'  Referenced at 0x{ref_va:08X}')
        disasm(ref_va - 48, 128)
        toff = tidx + 1
    off = idx + 1

# ============================================================
# 5. Find the function at the SECOND CryptImportKey site (0x40EE06)
#    This is likely the AUTH_CHALLENGE2 handler
# ============================================================
# Find function start (scan back for push ebp pattern)
print('\n=== Second CryptImportKey context (0x40EE06) ===')
# Start from 0x40EB6B which is after the first key gen function
disasm(0x40EB6B, 700, 'Full auth crypto block (0x40EB6B-0x40EE50)')

# ============================================================
# 6. Trace the opcode byte being set
# ============================================================
# In BbDevMgr, the opcode is at [this+0x78]
# mov byte ptr [reg+0x78], imm8  → C6 xx 78 imm
print('\n=== Opcode writes to [reg+0x78] ===')
# Pattern: C6 4x 78 xx  or  C6 4x 78 xx (mov byte ptr [...+0x78], imm8)
# More flexible: search for 0x78 offset writes
for pattern_prefix in [b'\xC6\x40\x78', b'\xC6\x41\x78', b'\xC6\x42\x78',
                        b'\xC6\x43\x78', b'\xC6\x46\x78', b'\xC6\x47\x78']:
    off = 0
    while True:
        idx = text_data.find(pattern_prefix, off)
        if idx < 0: break
        imm = text_data[idx+3]
        site_va = TEXT_START + idx
        name_ptr = u32_va(0x471840 + imm*4) if imm < 30 else 0
        name = read_str(name_ptr) if 0x400000 < name_ptr < 0x490000 else '?'
        print(f'  0x{site_va:08X}: mov byte ptr [...+0x78], 0x{imm:02X} ({name})')
        off = idx + 1

# Also C6 85/86/87 patterns (mod r/m)
for base in [0x80, 0x81, 0x82, 0x83, 0x86, 0x87]:
    pattern = bytes([0xC6, base]) + b'\x78\x00\x00\x00'
    off = 0
    while True:
        idx = text_data.find(pattern, off)
        if idx < 0: break
        imm = text_data[idx+6]
        site_va = TEXT_START + idx
        if imm < 30:
            name_ptr = u32_va(0x471840 + imm*4) if imm < 30 else 0
            name = read_str(name_ptr) if 0x400000 < name_ptr < 0x490000 else '?'
            print(f'  0x{site_va:08X}: mov byte ptr [...+0x78], 0x{imm:02X} ({name})')
        off = idx + 1

print('\nDONE')
