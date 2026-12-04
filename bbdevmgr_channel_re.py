#!/usr/bin/env python3.12
"""Deep trace of BbDevMgr.exe channel protocol state machine.

Focus on:
1. What bytes go on the wire for CHANNEL_OPEN, AUTH_RESPONSE, etc.
2. The exact WriteFile buffer contents
3. The connection/IOCTL sequence
4. Full IOCTL function (0x418E00 area) to understand setup
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

with open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/BbDevMgr.exe', 'rb') as f:
    PE = f.read()

IMAGE_BASE = 0x400000

def va2off(va):
    return va - IMAGE_BASE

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

TEXT_START = 0x401000
TEXT_SIZE = 0x54AA9
text_data = read_va(TEXT_START, TEXT_SIZE)

def disasm_range(va, size, label=''):
    off = va2off(va)
    code = PE[off:off+size]
    if label:
        print(f'\n{"="*60}')
        print(f'=== {label} ===')
        print(f'{"="*60}')
    for i in md.disasm(code, va):
        print(f'  {i.address:08X}  {i.mnemonic:8s} {i.op_str}')

# ============================================================
# 1. The function containing the WriteFile at 0x418A6D
#    This is the main USB write wrapper. Find its start.
# ============================================================
# Scan backward for function prologue
for start in range(0x418A30, 0x418800, -1):
    off = va2off(start)
    # push ebp; mov ebp, esp  OR  push esi; ...
    if PE[off] == 0x55 and PE[off+1] == 0x8B and PE[off+2] == 0xEC:
        disasm_range(start, 0x418B00 - start, f'Write function (from 0x{start:08X})')
        break

# ============================================================
# 2. The function containing ReadFile at 0x4189AA
# ============================================================
for start in range(0x418980, 0x418800, -1):
    off = va2off(start)
    if PE[off] == 0x55 and PE[off+1] == 0x8B and PE[off+2] == 0xEC:
        disasm_range(start, 0x418A30 - start, f'Read function (from 0x{start:08X})')
        break

# ============================================================
# 3. The IOCTL dispatcher function (0x418E00 area)
#    Contains IOCTL 0x222044, 0x222048
# ============================================================
for start in range(0x418E20, 0x418B00, -1):
    off = va2off(start)
    if PE[off] == 0x55 and PE[off+1] == 0x8B and PE[off+2] == 0xEC:
        disasm_range(start, 0x419300 - start, f'IOCTL function (from 0x{start:08X})')
        break

# ============================================================
# 4. The WriteFile wrapper at 0x40F10A (smaller function)
#    This is called by channel code for packet writes
# ============================================================
disasm_range(0x40F0E5, 160, 'Small WriteFile wrapper (0x40F0E5)')

# ============================================================
# 5. ChannelManager::Connect - full disassembly
# ============================================================
disasm_range(0x4172C9, 300, 'ChannelManager::Connect')

# ============================================================
# 6. ChannelManager::Dispatch - full disassembly
# ============================================================
disasm_range(0x4173E6, 500, 'ChannelManager::Dispatch')

# ============================================================
# 7. Find what calls ChannelManager::Connect
#    It's vtable[7] at 0x45D1D4 + 0x1C = 0x45D1F0
# ============================================================
print('\n=== Xrefs calling Connect (0x4172C9) ===')
# Direct call references
target_bytes = struct.pack('<I', 0x4172C9)
off = 0
while True:
    idx = text_data.find(target_bytes, off)
    if idx < 0:
        break
    site_va = TEXT_START + idx
    # Check if this is a call or mov
    if idx > 0 and text_data[idx-1] == 0xE8:  # direct call
        print(f'  Direct call at 0x{site_va-1:08X}')
    elif idx > 1 and text_data[idx-2:idx] in (b'\xFF\x15', b'\xA3'):
        print(f'  Indirect ref at 0x{site_va-2:08X}')
    else:
        # Check if it's in a vtable or data ref
        if site_va >= 0x456000:
            print(f'  Data ref at 0x{site_va:08X} (vtable?)')
    off = idx + 1

# Also search for vtable calls: call [reg + 0x1C]
# Since vtable[7] * 4 = 0x1C
# Pattern: FF 51 1C (call [ecx+0x1C]) or FF 52 1C, FF 53 1C, etc.
print('\n=== Vtable[7] calls (call [reg+0x1C]) ===')
for base_reg in range(8):
    if base_reg == 4:  # ESP
        continue
    modrm = 0x50 + base_reg
    pattern = bytes([0xFF, modrm, 0x1C])
    off = 0
    while True:
        idx = text_data.find(pattern, off)
        if idx < 0:
            break
        site_va = TEXT_START + idx
        print(f'  call [{["eax","ecx","edx","ebx","esp","ebp","esi","edi"][base_reg]}+0x1C] at 0x{site_va:08X}')
        disasm_range(site_va - 24, 48)
        off = idx + 1

# ============================================================
# 8. The opcode name strings — decode more context
# ============================================================
print('\n=== All BbDevMgr channel opcode names ===')
for keyword in [b'CHANNEL_', b'AUTH_', b'EVENT_CALLBACK']:
    off = 0
    rdata = read_va(0x456000, 0x20000)
    while True:
        idx = rdata.find(keyword, off)
        if idx < 0:
            break
        va = 0x456000 + idx
        s = read_str(va)
        print(f'  0x{va:08X}: "{s}"')
        off = idx + 1

# ============================================================
# 9. Find the packet build function that creates channel packets
#    Search for mov byte ptr [...], 3  (opcode 3 = CHANNEL_OPEN_REQUEST)
# ============================================================
print('\n=== CHANNEL_OPEN_REQUEST packet build ===')
# Pattern: C6 ... 03 near a string ref to channel name
# Look for "RIMDeviceConfig" or "BootRom" channel names
for name in [b'RIMDeviceConfig', b'RIMLoader', b'BootRom', b'DeviceMgr']:
    idx = rdata.find(name)
    if idx >= 0:
        va = 0x456000 + idx
        full = read_str(va)
        print(f'  Found channel name: 0x{va:08X} = "{full}"')
        # Find xrefs to this string
        str_bytes = struct.pack('<I', va)
        toff = 0
        while True:
            tidx = text_data.find(str_bytes, toff)
            if tidx < 0:
                break
            ref_va = TEXT_START + tidx
            print(f'    Xref at 0x{ref_va:08X}:')
            disasm_range(ref_va - 16, 64)
            toff = tidx + 1

print('\nDONE')
