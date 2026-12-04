#!/usr/bin/env python3.12
"""Trace BbDevMgr.exe USB I/O path.

Goal: find what USB operations the Windows driver performs when BbDevMgr
sends channel protocol data. This tells us which endpoint(s) and what
transport framing to use from Linux.

Key areas:
1. ReadFile/WriteFile imports → USB I/O
2. DeviceIoControl calls → custom IOCTL codes
3. The send callback chain: BbHostCommSend → channel write → USB write
4. The ChannelManager state machine (Connect, Dispatch, auth flow)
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
        print(f'\n=== {label} (0x{va:08X}) ===')
    for i in md.disasm(code, va):
        print(f'  {i.address:08X}  {i.mnemonic:8s} {i.op_str}')

# ============================================================
# 1. Find imports: ReadFile, WriteFile, DeviceIoControl, CreateFile
# ============================================================
print('=== Kernel32 import thunks (IAT entries) ===')
# Parse import directory to find KERNEL32 IAT
e_lfanew = struct.unpack_from('<I', PE, 0x3C)[0]
coff_off = e_lfanew + 4
opt_off = coff_off + 20
import_rva = struct.unpack_from('<I', PE, opt_off + 104)[0]

imp_off = va2off(IMAGE_BASE + import_rva)
kernel32_iat = None
while True:
    ilt_rva = struct.unpack_from('<I', PE, imp_off)[0]
    name_rva = struct.unpack_from('<I', PE, imp_off + 12)[0]
    iat_rva = struct.unpack_from('<I', PE, imp_off + 16)[0]
    if name_rva == 0:
        break
    dll_name = read_str(IMAGE_BASE + name_rva)
    if 'KERNEL32' in dll_name.upper():
        kernel32_iat = iat_rva
        # Walk ILT to find specific imports
        toff = va2off(IMAGE_BASE + ilt_rva)
        iat_off = iat_rva
        while True:
            entry = struct.unpack_from('<I', PE, toff)[0]
            if entry == 0:
                break
            if not (entry & 0x80000000):
                imp_name = read_str(IMAGE_BASE + entry + 2)
                iat_va = IMAGE_BASE + iat_off
                for target in ['ReadFile', 'WriteFile', 'DeviceIoControl',
                               'CreateFileA', 'CreateFileW', 'CloseHandle',
                               'GetOverlappedResult', 'WaitForSingleObject',
                               'CancelIo']:
                    if imp_name == target:
                        print(f'  {target}: IAT VA=0x{iat_va:08X}')
            toff += 4
            iat_off += 4
    imp_off += 20

# ============================================================
# 2. Find call sites for ReadFile and WriteFile
# ============================================================
print('\n=== ReadFile/WriteFile call sites ===')
# Need to find the IAT addresses for these functions
# Search for them in the IAT by scanning for name matches
e_lfanew = struct.unpack_from('<I', PE, 0x3C)[0]
coff_off = e_lfanew + 4
opt_off = coff_off + 20
import_rva = struct.unpack_from('<I', PE, opt_off + 104)[0]

targets = {}
imp_off = va2off(IMAGE_BASE + import_rva)
while True:
    ilt_rva = struct.unpack_from('<I', PE, imp_off)[0]
    name_rva = struct.unpack_from('<I', PE, imp_off + 12)[0]
    iat_rva = struct.unpack_from('<I', PE, imp_off + 16)[0]
    if name_rva == 0:
        break
    dll_name = read_str(IMAGE_BASE + name_rva)
    if ilt_rva:
        toff = va2off(IMAGE_BASE + ilt_rva)
        cur_iat = iat_rva
        while True:
            entry = struct.unpack_from('<I', PE, toff)[0]
            if entry == 0:
                break
            if not (entry & 0x80000000):
                imp_name = read_str(IMAGE_BASE + entry + 2)
                for t in ['ReadFile', 'WriteFile', 'DeviceIoControl',
                          'CreateFileA', 'CreateFileW']:
                    if imp_name == t:
                        targets[t] = IMAGE_BASE + cur_iat
            toff += 4
            cur_iat += 4
    imp_off += 20

for name, iat_va in targets.items():
    # Find call [iat_va] patterns
    iat_bytes = struct.pack('<I', iat_va)
    # FF 15 xx xx xx xx = call dword ptr [addr]
    pattern = b'\xFF\x15' + iat_bytes
    off = 0
    count = 0
    while True:
        idx = text_data.find(pattern, off)
        if idx < 0:
            break
        site_va = TEXT_START + idx
        count += 1
        if count <= 5:  # Show first 5 call sites
            print(f'\n  {name} call at 0x{site_va:08X}:')
            disasm_range(site_va - 40, 80)
        off = idx + 1
    print(f'  {name}: {count} total call sites, IAT=0x{iat_va:08X}')

# ============================================================
# 3. The 3 plugin callbacks passed to BbHostCommStart
#    cb1=0x40695B, cb2=0x406602, cb3=0x4067DE
# ============================================================
print('\n' + '='*60)
print('=== Plugin callbacks (passed to BbHostCommStart) ===')
print('='*60)

for label, va in [('cb1', 0x40695B), ('cb2', 0x406602), ('cb3', 0x4067DE)]:
    disasm_range(va, 200, f'Callback {label}')

# ============================================================
# 4. ChannelManager Connect (vtable[7] = 0x4172C9)
#    This sends the CHANNEL_OPEN_REQUEST
# ============================================================
print('\n' + '='*60)
print('=== ChannelManager::Connect (0x4172C9) ===')
print('='*60)
disasm_range(0x4172C9, 300)

# ============================================================
# 5. ChannelManager Dispatch (vtable[8] = 0x4173E6)
#    This is the main message handler
# ============================================================
print('\n' + '='*60)
print('=== ChannelManager::Dispatch (0x4173E6) ===')
print('='*60)
disasm_range(0x4173E6, 400)

# ============================================================
# 6. Find the USB write function used by BbDevMgr
#    The send chain: BbHostCommSend ptrs are at 0x4801EC
#    For the built-in phone handler, the send function is
#    somewhere in BbDevMgr.exe itself
# ============================================================
print('\n' + '='*60)
print('=== USB send function search ===')
print('='*60)
# The third dispatch ref at 0x417433 calls the send function
disasm_range(0x417410, 128, 'Dispatch call site at 0x417433')

# ============================================================
# 7. Find the connection setup function that opens the USB device
#    Look for CreateFileA/W near SetupDi calls
# ============================================================
print('\n' + '='*60)
print('=== SetupDi import sites ===')
print('='*60)
# Find SETUPAPI imports
imp_off = va2off(IMAGE_BASE + import_rva)
while True:
    ilt_rva = struct.unpack_from('<I', PE, imp_off)[0]
    name_rva = struct.unpack_from('<I', PE, imp_off + 12)[0]
    iat_rva = struct.unpack_from('<I', PE, imp_off + 16)[0]
    if name_rva == 0:
        break
    dll_name = read_str(IMAGE_BASE + name_rva)
    if 'SETUPAPI' in dll_name.upper():
        toff = va2off(IMAGE_BASE + ilt_rva)
        cur_iat = iat_rva
        while True:
            entry = struct.unpack_from('<I', PE, toff)[0]
            if entry == 0:
                break
            if not (entry & 0x80000000):
                imp_name = read_str(IMAGE_BASE + entry + 2)
                iat_va = IMAGE_BASE + cur_iat
                print(f'  {imp_name}: IAT VA=0x{iat_va:08X}')
            toff += 4
            cur_iat += 4
    imp_off += 20

# ============================================================
# 8. Search for GUID structures (device interface GUIDs)
# ============================================================
print('\n=== GUID search in .rdata/.data ===')
# Look for the standard BlackBerry USB device interface GUID
# Common pattern: {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}
# as a 16-byte binary structure
# Try scanning for known RIM GUIDs or any GUID-like patterns
guid_str = b'{'
rdata = read_va(0x456000, 0x20000)
off = 0
while True:
    idx = rdata.find(guid_str, off)
    if idx < 0:
        break
    s = rdata[idx:idx+39]
    try:
        t = s.decode('ascii')
        if len(t) >= 38 and t[9] == '-' and t[14] == '-':
            va = 0x456000 + idx
            print(f'  0x{va:08X}: "{t[:38]}"')
    except:
        pass
    off = idx + 1

print('\nDONE')
