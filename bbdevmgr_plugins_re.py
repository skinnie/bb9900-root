#!/usr/bin/env python3 -u
"""BbDevMgr.exe plugin architecture analysis.

FINDING: The dispatch table at 0x4801EC is populated by GetProcAddress!
BbDevMgr loads DLL plugins and resolves 3 function pointers from each.

Tables (6 entries each):
  0x4801B0 (6 bytes)   = enabled flags
  0x4801B8 (6 dwords)  = DLL module handles (LoadLibrary results)
  0x4801EC (6 dwords)  = function pointer 3 (the dispatch entry!)
  0x480204 (6 dwords)  = function pointer 2
  0x48021C (6 dwords)  = function pointer 1

The strings at 0x45BE08, 0x45BE18, 0x45BE28 are GetProcAddress names.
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

def disasm(va, size=256, label=''):
    off = va2off(va)
    code = PE[off:off+size]
    if label: print(f'\n=== {label} (VA 0x{va:08X}) ===')
    for i in md.disasm(code, va):
        print(f'  {i.address:08X}  {i.mnemonic:8s} {i.op_str}')

# ============================================================
# 1. Read the GetProcAddress export names
# ============================================================
print('=== GetProcAddress export names ===')
for label, va in [('func3 (dispatch)', 0x45BE08), ('func2', 0x45BE18), ('func1', 0x45BE28)]:
    s = read_str(va)
    print(f'  {label}: 0x{va:08X} = "{s}"')

# ============================================================
# 2. Read all strings in the config area around 0x45BE
# ============================================================
print('\n=== Config strings area 0x45BD00-0x45BF00 ===')
off = va2off(0x45BD00)
end = va2off(0x45BF00)
pos = off
while pos < end:
    # Find start of printable string
    if PE[pos] < 0x20 or PE[pos] >= 0x7F:
        pos += 1
        continue
    # Read string
    sstart = pos
    while pos < end and PE[pos] >= 0x20 and PE[pos] < 0x7F:
        pos += 1
    s = PE[sstart:pos].decode('ascii', errors='replace')
    if len(s) >= 3:
        va = IMAGE_BASE + sstart
        print(f'  0x{va:08X}: "{s}"')

# ============================================================
# 3. The DLL module handles come from LoadLibraryA at 0x45610C
#    The DLL paths come from the config file parsing loop.
#    Look at what's pushed to LoadLibraryA
# ============================================================
print('\n=== LoadLibraryA call sites ===')
TEXT_START = 0x401000
TEXT_SIZE = 0x54AA9
text_data = read_va(TEXT_START, TEXT_SIZE)
# FF 15 0C 61 45 00 = call dword ptr [0x45610C]
pattern = b'\xFF\x15\x0C\x61\x45\x00'
off = 0
while True:
    idx = text_data.find(pattern, off)
    if idx < 0: break
    site_va = TEXT_START + idx
    print(f'  LoadLibraryA at 0x{site_va:08X}')
    disasm(site_va - 32, 64)
    off = idx + 1

# ============================================================
# 4. What config file is being read?
#    The init function at 0x40B64E reads from a file handle
#    via ReadFile (0x456108) and FindFirstFileA (0x456110)
# ============================================================
print('\n=== Config file path ===')
# The file name is at 0x480070 (pushed at 0x40B70F)
# But that's BSS. Let's trace where it's written.
# Actually look at FindFirstFileA call:
# push 0x480070        ; path
# push eax             ; (from string building)
# call [0x456110]      ; FindFirstFileA
#
# The path is built from string concatenation. Let's read the
# string literals used in the builder

for va in [0x45BE94, 0x45BE92, 0x45BE74, 0x45BE50, 0x45BE4C,
           0x45BE48, 0x45BE44, 0x45BE40, 0x45BE38]:
    s = read_str(va)
    print(f'  0x{va:08X}: "{s}"')

# ============================================================
# 5. Now: what are the 30 opcode names really used for?
#    The name table at 0x471840 — are these INSIDE a plugin DLL
#    or in BbDevMgr.exe itself?
# ============================================================
print('\n=== Opcode name table at 0x471840 ===')
for i in range(30):
    ptr = u32_va(0x471840 + i*4)
    if 0x400000 < ptr < 0x490000:
        name = read_str(ptr)
        print(f'  [{i:2d}] 0x{ptr:08X} = "{name}"')

# ============================================================
# 6. Find xrefs to the opcode name table itself
# ============================================================
print('\n=== Xrefs to 0x471840 (opcode name table) ===')
table_bytes = struct.pack('<I', 0x471840)
off = 0
while True:
    idx = text_data.find(table_bytes, off)
    if idx < 0: break
    site_va = TEXT_START + idx
    print(f'  Ref at 0x{site_va:08X}')
    disasm(site_va - 16, 48)
    off = idx + 1

# ============================================================
# 7. The vtable at 0x45D1D4 — the Connect function (vtable[7] = 0x4172C9)
#    sends CHANNEL_OPEN. What channel name does it send?
# ============================================================
print('\n=== Connect function 0x4172C9 ===')
disasm(0x4172C9, 300, 'Connect vtable[7]')

# ============================================================
# 8. The state machine — what opcodes does the channel manager handle?
#    vtable[8] = 0x4173E6 is the dispatch.
#    Look at bounds checking before the dispatch call
# ============================================================
print('\n=== Dispatch with bounds check ===')
disasm(0x4173C0, 128, 'Full dispatch (from 0x4173C0)')

# ============================================================
# 9. Find what DLL names might be on disk next to BbDevMgr.exe
# ============================================================
# The init reads from some config/directory. The filter is
# at 0x45BE94 or nearby. Let's check those strings again more carefully
print('\n=== Extended string dump 0x45BDF0-0x45BEA0 ===')
off = va2off(0x45BDF0)
end = va2off(0x45BEA0)
pos = off
while pos < end:
    if PE[pos] < 0x20 or PE[pos] >= 0x7F:
        pos += 1
        continue
    sstart = pos
    while pos < end and PE[pos] >= 0x20 and PE[pos] < 0x7F:
        pos += 1
    s = PE[sstart:pos].decode('ascii', errors='replace')
    if len(s) >= 1:
        va = IMAGE_BASE + sstart
        print(f'  0x{va:08X}: "{s}"')

# ============================================================
# 10. Check the second file reference at 0x458308
#     (used in the USB connection setup at 0x40BA0A)
# ============================================================
print('\n=== USB pipe name ===')
print(f'  0x458308: "{read_str(0x458308)}"')

# Also check for RimDeviceManager channel name
for keyword in [b'RimDevice', b'RIMDevice', b'DeviceMgr', b'DeviceManager']:
    off = 0
    rdata = read_va(0x456000, 0x1A42C)
    while True:
        idx = rdata.find(keyword, off)
        if idx < 0: break
        str_va = 0x456000 + idx
        full = read_str(str_va)
        print(f'  Found: 0x{str_va:08X} = "{full}"')
        off = idx + 1

print('\nDONE')
