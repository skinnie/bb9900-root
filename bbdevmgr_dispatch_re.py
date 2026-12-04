#!/usr/bin/env python3 -u
"""Trace BbDevMgr dispatch table init and CHANNEL_OPEN flow.

Key finding from previous: the dispatch table at 0x4801EC is populated
at 0x40B685 (rep stosd pattern). Let's decode the init function and
find all handler addresses.

Also: the auth response is a Microsoft SIMPLEBLOB:
  [bType=1][bVersion=2][reserved=0][aiKeyAlg u32][encrypted session key]

But the 9900 has NO password → auth may be skipped!
Need to find what happens after CHANNEL_OPEN_ACK (0x04).
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

with open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/BbDevMgr.exe', 'rb') as f:
    PE = f.read()

IMAGE_BASE = 0x400000

def va2off(va):
    rva = va - IMAGE_BASE
    return rva  # all sections are at their RVA in this PE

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

TEXT_START = 0x401000
TEXT_SIZE = 0x54AA9
text_data = read_va(TEXT_START, TEXT_SIZE)

# ============================================================
# 1. Dispatch table init at 0x40B685
# ============================================================
# Context around 0x40B685: "c06a06bfec014800f3ab59bf"
# C0 = ? , 6A 06 = push 6, BF EC014800 = mov edi, 0x4801EC, F3 AB = rep stosd
# The rep stosd fills [edi] with eax for ecx iterations
# Need to find what eax and ecx were before this
disasm(0x40B660, 128, 'Dispatch table init')

# ============================================================
# 2. The second ref at 0x40B98F writes individual entries
# ============================================================
disasm(0x40B960, 200, 'Dispatch table individual writes')

# ============================================================
# 3. Full function containing dispatch table init
# ============================================================
# Find function start (scan back for push ebp or push N; push addr)
# From 0x40B660, look for the function prologue
for scan_va in range(0x40B650, 0x40B500, -1):
    off = va2off(scan_va)
    if PE[off] == 0x55 and PE[off+1] in (0x8B, 0x89):  # push ebp; mov ebp,esp
        disasm(scan_va, 0x40BA00 - scan_va, f'Full init function (from 0x{scan_va:08X})')
        break

# ============================================================
# 4. Search for CHANNEL_OPEN_READY (opcode 6) being sent
# ============================================================
print('\n=== CHANNEL_OPEN_READY (opcode 6) sends ===')
# When host opens channel successfully, it sends opcode 6
# Search for push 6 or mov [reg], 6 near send calls
# Actually, the opcode is stored at [this+0x78]
# mov byte ptr [reg+0x78], 6 → C6 4x 78 06
for base_reg in range(8):
    # C6 40+reg 78 06
    if base_reg < 8:
        modrm = 0x40 + base_reg
        if modrm == 0x44 or modrm == 0x45:  # SIB or EBP special
            continue
        pattern = bytes([0xC6, modrm, 0x78, 0x06])
        off = 0
        while True:
            idx = text_data.find(pattern, off)
            if idx < 0: break
            site_va = TEXT_START + idx
            print(f'  Found at 0x{site_va:08X}')
            disasm(site_va - 32, 96)
            off = idx + 1

# ============================================================
# 5. Find CHANNEL_OPEN_REQUEST handler (what happens when device sends 3)
# ============================================================
# Opcode 3 (CHANNEL_OPEN_REQUEST) might be what the HOST sends
# Opcode 4 (CHANNEL_OPEN_ACK) is what the device sends back
# The HOST handler for opcode 4 would be what runs after the device ACKs
#
# Search for the handler that processes opcode 4 (CHANNEL_OPEN_ACK)
# This would reference the name string at 0x457B10
ack_str_va = 0x457B10  # "CHANNEL_OPEN_ACK"
ack_bytes = struct.pack('<I', ack_str_va)
off = 0
while True:
    idx = text_data.find(ack_bytes, off)
    if idx < 0: break
    site_va = TEXT_START + idx
    print(f'\n  Ref to "CHANNEL_OPEN_ACK" at 0x{site_va:08X}')
    disasm(site_va - 48, 128)
    off = idx + 1

# ============================================================
# 6. Find the CHANNEL_OPEN_REQUEST builder (what host sends)
# ============================================================
req_str_va = 0x457B24  # "CHANNEL_OPEN_REQUEST"
req_bytes = struct.pack('<I', req_str_va)
off = 0
while True:
    idx = text_data.find(req_bytes, off)
    if idx < 0: break
    site_va = TEXT_START + idx
    print(f'\n  Ref to "CHANNEL_OPEN_REQUEST" at 0x{site_va:08X}')
    disasm(site_va - 48, 128)
    off = idx + 1

# ============================================================
# 7. Find the event handling for channel open flow
# ============================================================
# Search for "EVENT_CALLBACK_AUTHRES" string refs
authres_str = b'EVENT_CALLBACK_AUTHRES'
rdata = read_va(0x456000, 0x1A42C)
idx = rdata.find(authres_str)
if idx >= 0:
    str_va = 0x456000 + idx
    str_bytes = struct.pack('<I', str_va)
    off = 0
    while True:
        tidx = text_data.find(str_bytes, off)
        if tidx < 0: break
        ref_va = TEXT_START + tidx
        print(f'\n  Ref to "EVENT_CALLBACK_AUTHRES" at 0x{ref_va:08X}')
        disasm(ref_va - 32, 128)
        off = tidx + 1

# ============================================================
# 8. The critical question: what does CHANNEL_OPEN_ACK handler do?
# ============================================================
# In the host-side code, when the device sends CHANNEL_OPEN_ACK (4),
# the host should either:
# a) Start the auth challenge-response (if password required)
# b) Send CHANNEL_OPEN_READY (6) directly (if no password)
# c) Wait for AUTH_CHALLENGE (10) from device
#
# Let's find the function that handles the state machine
# Search for state/phase comparisons

# ============================================================
# 9. Decode the second dispatch table ref at 0x40B98F
# ============================================================
# This writes individual handler entries: "mov [0x4801EC + offset], handler_addr"
# Format: 89 86 EC 01 48 00 (mov [esi+0x4801EC], eax)
# or: 89 BE ... (mov [esi+...], edi)
print('\n=== Individual handler writes near 0x40B98F ===')
disasm(0x40B970, 300, 'Handler registration block')

# ============================================================
# 10. The vtable[7] Connect function sends CHANNEL_OPEN
# ============================================================
# From the loaderConnect analysis:
#   vtable[0x08]() → query
#   vtable[0x0c]() → HELLO (sends 0x64, expects 0x65)
# So the HELLO is part of the connection after channel open
# Let's find the vtable dispatch for 0x0c
print('\n=== Channel Manager vtable 0x45D1D4 entries ===')
vtable_va = 0x45D1D4
for i in range(19):
    handler = u32_va(vtable_va + i*4)
    print(f'  [{i:2d}] = 0x{handler:08X}')

# Disassemble vtable[3] which is likely HELLO or query
handler_3 = u32_va(vtable_va + 3*4)
disasm(handler_3, 128, f'vtable[3] handler at 0x{handler_3:08X}')

print('\nDONE')
