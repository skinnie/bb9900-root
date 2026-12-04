#!/usr/bin/env python3.12
"""Trace the actual USB I/O subroutines in RimUsb.sys.

From the WRITE_DATA (0x222048) handler:
  - After converting input to wchar and storing at [ctx+0xb4]:
  - Calls 0x12764 (pre-write setup?)
  - Branches on [ebx+0x18]+8 == 0x32:
    - YES → 0x12978
    - NO  → 0x14260
  - Then calls 0x13602 (post-write?)

Also trace:
  - 0x14270 (called by READ_STATUS)
  - 0x12622 (called by READ_DATA after getting data)
  - 0x12104 (called early in IOCTL dispatch)
  - 0x1214e (called at end of IOCTL dispatch)

The goal: find which WDF function table offsets are used for USB pipe I/O,
and how the driver selects which endpoint/pipe to use.
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

DRIVER_PATH = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/RimUsb.sys'

with open(DRIVER_PATH, 'rb') as f:
    PE = f.read()

e_lfanew = struct.unpack_from('<I', PE, 0x3C)[0]
coff_off = e_lfanew + 4
opt_off = coff_off + 20
opt_size = struct.unpack_from('<H', PE, coff_off + 16)[0]
IMAGE_BASE = struct.unpack_from('<I', PE, opt_off + 28)[0]

sections = []
sec_off = opt_off + opt_size
for i in range(struct.unpack_from('<H', PE, coff_off + 2)[0]):
    name = PE[sec_off:sec_off+8].rstrip(b'\x00').decode('ascii', errors='replace')
    rva = struct.unpack_from('<I', PE, sec_off + 12)[0]
    vsize = struct.unpack_from('<I', PE, sec_off + 8)[0]
    rawoff = struct.unpack_from('<I', PE, sec_off + 20)[0]
    rawsize = struct.unpack_from('<I', PE, sec_off + 16)[0]
    sections.append((name, rva, vsize, rawoff, rawsize))
    sec_off += 40

def rva2off(rva):
    for name, srva, vsize, rawoff, rawsize in sections:
        if srva <= rva < srva + max(vsize, rawsize):
            return rawoff + (rva - srva)
    return None

def va2off(va):
    return rva2off(va - IMAGE_BASE)

def read_va(va, size):
    off = va2off(va)
    if off is None:
        return b'\x00' * size
    return PE[off:off+size]

def u32_va(va):
    off = va2off(va)
    if off is None:
        return 0
    return struct.unpack_from('<I', PE, off)[0]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def disasm_range(va, size, label=''):
    off = va2off(va)
    if off is None:
        print(f'  <unmapped VA 0x{va:08X}>')
        return
    code = PE[off:off+size]
    if label:
        print(f'\n{"="*60}')
        print(f'=== {label} ===')
        print(f'{"="*60}')
    for i in md.disasm(code, va):
        print(f'  {i.address:08X}  {i.mnemonic:8s} {i.op_str}')

def disasm_func(va, label='', max_size=0x300):
    """Disassemble until ret or int3."""
    off = va2off(va)
    if off is None:
        print(f'  <unmapped VA 0x{va:08X}>')
        return
    code = PE[off:off+max_size]
    if label:
        print(f'\n{"="*60}')
        print(f'=== {label} ===')
        print(f'{"="*60}')
    for i in md.disasm(code, va):
        print(f'  {i.address:08X}  {i.mnemonic:8s} {i.op_str}')
        if i.mnemonic == 'ret' or i.mnemonic == 'int3':
            break

# Key subroutines from the IOCTL handlers:
subs = [
    (0x12104, 'IOCTL prologue helper'),
    (0x1214e, 'IOCTL epilogue helper'),
    (0x12622, 'READ_DATA copy handler'),
    (0x12764, 'Pre-write setup'),
    (0x12978, 'Write path A (device type 0x32)'),
    (0x12c04, 'IOCTL 0x222040 handler sub'),
    (0x12cf4, 'URB submit (0xB1 = pipe reset?)'),
    (0x12dee, 'IOCTL 0x22205C handler sub'),
    (0x13268, 'IOCTL 0x222034 handler sub'),
    (0x13602, 'Post-write handler'),
    (0x14260, 'Write path B (device type != 0x32)'),
    (0x14270, 'READ_STATUS pre-check'),
    (0x148ec, 'Large write handler'),
    (0x14a8a, 'memcpy-like helper'),
]

for va, name in subs:
    disasm_func(va, f'{name} (0x{va:08X})', max_size=0x300)

# ============================================================
# Now look at WDF function table access patterns
# ============================================================
print('\n' + '='*60)
print('=== WDF function table call sites ===')
print('='*60)
# WDF calls go through [0x1Fxxx] addresses
# Let's find all indirect calls to 0x1Fxxx range
for section_name, srva, vsize, rawoff, rawsize in sections:
    if section_name not in ('PAGE', '.text', 'INIT'):
        continue
    data = PE[rawoff:rawoff+rawsize]
    off = 0
    wdf_calls = {}
    while off < len(data) - 6:
        # FF 15 xx xx xx xx = call [addr]
        if data[off] == 0xFF and data[off+1] == 0x15:
            addr = struct.unpack_from('<I', data, off+2)[0]
            if 0x1F000 <= addr <= 0x1FFFF:
                va = IMAGE_BASE + srva + off
                wdf_calls.setdefault(addr, []).append(va)
        off += 1

    for addr in sorted(wdf_calls.keys()):
        sites = wdf_calls[addr]
        # WDF function table offset
        wdf_off = addr - 0x1F000
        func_idx = wdf_off // 4
        print(f'\n  WDF table [0x{addr:08X}] (offset 0x{wdf_off:03X}, index {func_idx}):')
        print(f'    Called from: {", ".join(f"0x{s:08X}" for s in sites[:8])}')
        if len(sites) > 8:
            print(f'    ... and {len(sites)-8} more')

# ============================================================
# Device context structure layout
# ============================================================
print('\n' + '='*60)
print('=== Device context field accesses ===')
print('='*60)
# ebx = device context pointer in IOCTL handler
# Trace all [ebx + offset] accesses
for section_name, srva, vsize, rawoff, rawsize in sections:
    if section_name not in ('PAGE',):
        continue
    data = PE[rawoff:rawoff+rawsize]
    ctx_fields = {}
    for off in range(len(data) - 6):
        # Look for [ebx + disp8] or [ebx + disp32]
        b = data[off]
        if b in (0x43, 0x4B, 0x53, 0x73, 0x7B, 0x83, 0x8B, 0xBB, 0xB3):
            # These are ModRM bytes with ebx base + disp8
            modrm = data[off]
            if off > 0:
                prev = data[off-1]
                # Check it's part of a valid instruction
                if (modrm & 0x07) == 3 and (modrm & 0xC0) == 0x40:
                    # [ebx + disp8]
                    disp = data[off+1]
                    ctx_fields.setdefault(disp, []).append(IMAGE_BASE + srva + off - 1)

    # Also look for [ebx + disp32]
    for off in range(len(data) - 7):
        modrm = data[off]
        if (modrm & 0x07) == 3 and (modrm & 0xC0) == 0x80:
            disp = struct.unpack_from('<I', data, off+1)[0]
            if disp < 0x200:
                ctx_fields.setdefault(disp, []).append(IMAGE_BASE + srva + off - 1)

print('\nDONE')
