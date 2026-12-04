#!/usr/bin/env python3.12
"""Trace the CORE USB I/O function in RimUsb.sys at 0x13E8E.

Write path B (0x14260) is a jmp to 0x13E8E.
READ_STATUS (0x14270) also calls 0x13E8E.
Write path A (0x12978) also falls through to 0x14260→0x13E8E.

Also trace:
- 0x12748 — the URB submit function
- 0x123C8 — called by pre-write setup
- 0x1277C — alternative write for devices matching [0x1F6B8]

KEY FINDING: The URB structure at 0x50 bytes maps to
_URB_CONTROL_VENDOR_OR_CLASS_REQUEST:
  +0x00: Hdr.Length (u16) = 0x50
  +0x02: Hdr.Function (u16) = 0x17 (CLASS_DEVICE) or 0x0B (CLASS_INTERFACE)
  +0x14: TransferFlags (u32) — 0=OUT, 1=IN, 3=IN+SHORT_OK
  +0x18: TransferBufferLength (u32)
  +0x1C: TransferBuffer (ptr)
  +0x20: TransferBufferMDL (ptr)
  +0x24: UrbLink (ptr)
  +0x48: RequestTypeReservedBits (u8)
  +0x49: Request/bRequest (u8) — 0xA2, 0xA6, 0xA9, 0xB1
  +0x4A: Value/wValue (u16)
  +0x4C: Index/wIndex (u16)

This means the BB communicates via USB CLASS control transfers on EP0!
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

# Core function at 0x13E8E
disasm_range(0x13E8E, 0x400, 'Core I/O function (0x13E8E)')

# URB submit function
disasm_range(0x12748, 0x100, 'URB submit (0x12748)')

# Pre-write helper
disasm_range(0x123C8, 0x200, 'Pre-write helper (0x123C8)')

# Alternative write
disasm_range(0x1277C, 0x100, 'Alternative write (0x1277C)')

# Also look at the EvtDeviceAdd function we found earlier
# It was at WDF_DRIVER_CONFIG + 4
config_va = 0x1EE44
device_add_va = u32_va(config_va + 4)
if device_add_va:
    print(f'\n*** EvtDriverDeviceAdd at 0x{device_add_va:08X} ***')
    disasm_range(device_add_va, 0x600, f'EvtDriverDeviceAdd')

print('\nDONE')
