#!/usr/bin/env python3.12
"""Deep trace of RimUsb.sys IOCTL handlers.

The IOCTL dispatch switch is at 0x20E6C. Handler targets:
  0x222018 → 0x21032
  0x222020 → 0x20FE1
  0x222034 → 0x20F67
  0x222038 → 0x20F04  (READ_STATUS)
  0x22203C → 0x20EBB
  0x222040 → 0x20EA8 (computed)
  0x222044 → 0x2107A  (READ_DATA)
  0x222048 → 0x212BA  (WRITE_DATA)
  0x22204E → 0x211DF
  0x222050 → 0x211A3
  0x222054 → 0x2116B
  0x222058 → 0x2111F
  0x22205C → 0x21112

Also trace the function containing the IOCTL dispatch to find:
1. How the driver context (pipe handles) is accessed
2. What WDF functions are called for USB I/O
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

DRIVER_PATH = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/RimUsb.sys'

with open(DRIVER_PATH, 'rb') as f:
    PE = f.read()

e_lfanew = struct.unpack_from('<I', PE, 0x3C)[0]
coff_off = e_lfanew + 4
num_sections = struct.unpack_from('<H', PE, coff_off + 2)[0]
opt_off = coff_off + 20
opt_size = struct.unpack_from('<H', PE, coff_off + 16)[0]
IMAGE_BASE = struct.unpack_from('<I', PE, opt_off + 28)[0]

sections = []
sec_off = opt_off + opt_size
for i in range(num_sections):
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

def read_str(va, maxlen=200):
    off = va2off(va)
    if off is None:
        return '<unmapped>'
    end = PE.index(b'\x00', off, off+maxlen) if b'\x00' in PE[off:off+maxlen] else off+maxlen
    return PE[off:end].decode('ascii', errors='replace')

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

# ============================================================
# 1. Find the full IOCTL handler function (from prologue)
# ============================================================
# The IOCTL dispatch switch is at 0x20E6C. Find the function start.
print('=== Finding IOCTL function prologue ===')
for start in range(0x20E50, 0x20000, -1):
    off = va2off(start)
    if off and PE[off] == 0x55 and PE[off+1] == 0x8B and PE[off+2] == 0xEC:
        print(f'Found prologue at 0x{start:08X}')
        # Disassemble the full function (up to end of IOCTL dispatch)
        disasm_range(start, 0x213B0 - start, f'Full IOCTL dispatch function')
        break

# ============================================================
# 2. The WDF function table
# ============================================================
# WDF drivers call through a table loaded via WdfVersionBind.
# The table pointer is stored at a fixed location.
# In DriverEntry at 0x14B52: call [0x15058] = RtlQueryRegistryValues
# At 0x14B64: call 0x14C38 = WdfVersionBind (thunk at 0x14C38)
# After bind, the WDF function table is at [0x1F6B0]
print('\n=== WDF function table pointer ===')
wdf_table_ptr = u32_va(0x1F6B0)
print(f'WDF table ptr at [0x1F6B0] = 0x{wdf_table_ptr:08X}')

# The WDF function table starts at DriverGlobals + offset
# In WDF 1.7, functions are accessed as:
#   ((WDF_FUNCTION_TABLE*)(DriverGlobals + offset))->pfnWdfXxx
# The table is typically an array of function pointers

# Let me look at how WDF calls are made in the IOCTL handler
# They typically look like: call [reg + constant_offset]
# where reg points to the WDF function table

# ============================================================
# 3. Specifically trace the READ_DATA handler at 0x2107A
# ============================================================
disasm_range(0x2107A, 0x200, 'READ_DATA (0x222044) handler')

# ============================================================
# 4. Specifically trace the WRITE_DATA handler at 0x212BA
# ============================================================
disasm_range(0x212BA, 0x200, 'WRITE_DATA (0x222048) handler')

# ============================================================
# 5. Specifically trace the READ_STATUS handler at 0x20F04
# ============================================================
disasm_range(0x20F04, 0x100, 'READ_STATUS (0x222038) handler')

# ============================================================
# 6. Look at all device context structure accesses
# ============================================================
# In WDF drivers, the device context is obtained via
# WdfObjectGetTypedContext(device, TYPE)
# It stores pipe handles. Look for accesses to [reg + offset]
# that are used as pipe handles in USB operations.

# ============================================================
# 7. Find the device initialization (AddDevice callback)
# ============================================================
# In DriverEntry, the EvtDriverDeviceAdd callback is set
# in WDF_DRIVER_CONFIG. Find it.
print('\n=== Looking for EvtDriverDeviceAdd ===')
# In DriverEntry at 0x14B5D: push 0x1EE44 — this is likely
# the WDF_DRIVER_CONFIG structure address
config_va = 0x1EE44
print(f'WDF_DRIVER_CONFIG at 0x{config_va:08X}:')
for off in range(0, 0x20, 4):
    val = u32_va(config_va + off)
    print(f'  +0x{off:02X}: 0x{val:08X}')

# WDF_DRIVER_CONFIG layout:
# +0x00: Size (ULONG)
# +0x04: EvtDriverDeviceAdd
# +0x08: EvtDriverUnload
# +0x0C: DriverInitFlags
# +0x10: DriverPoolTag

device_add_va = u32_va(config_va + 4)
if device_add_va:
    print(f'\nEvtDriverDeviceAdd: 0x{device_add_va:08X}')
    disasm_range(device_add_va, 0x400, f'EvtDriverDeviceAdd at 0x{device_add_va:08X}')

# ============================================================
# 8. Search for USB pipe iteration in PAGE section
# ============================================================
print('\n=== USB pipe setup search ===')
# Look for WdfUsbInterfaceGetNumConfiguredPipes pattern
# The result is used as a loop bound, typically: cmp reg, result
# Then WdfUsbInterfaceGetConfiguredPipe(intf, i, &pipeInfo) in loop
# pipeInfo.EndpointAddress at offset 0x04 (WDF_USB_PIPE_INFORMATION)

# Scan PAGE section for call patterns that look like pipe iteration
page_start = IMAGE_BASE + 0x10000
page_data = read_va(page_start, 0x2000)

# Look for push 0 / push 1 / push 2 etc. near call instructions
# (pipe indices being pushed for WdfUsbInterfaceGetConfiguredPipe)
print('\nSearching for pipe index patterns...')
for idx_val in range(5):
    pattern = bytes([0x6A, idx_val])  # push imm8
    off = 0
    while True:
        idx = page_data.find(pattern, off)
        if idx < 0:
            break
        va = page_start + idx
        # Check if near a call
        nearby = page_data[max(0,idx-8):idx+16]
        if b'\xE8' in nearby or b'\xFF' in nearby:
            # Could be a pipe index push near a WDF call
            if idx_val <= 3:  # Only show 0-3
                pass  # Too noisy
        off = idx + 1

# ============================================================
# 9. Scan for all subroutines called from the IOCTL handlers
# ============================================================
print('\n=== Subroutine calls from IOCTL dispatch ===')
# The IOCTL function spans roughly 0x20C1C to 0x213B0
ioctl_code = read_va(0x20C1C, 0x213B0 - 0x20C1C)
call_targets = set()
for insn in md.disasm(ioctl_code, 0x20C1C):
    if insn.mnemonic == 'call':
        op = insn.op_str
        if op.startswith('0x'):
            target = int(op, 16)
            call_targets.add(target)
        elif op.startswith('dword ptr [0x'):
            addr = int(op.split('[')[1].split(']')[0], 16)
            call_targets.add(('indirect', addr))

print('Direct calls:')
for t in sorted(c for c in call_targets if isinstance(c, int)):
    print(f'  0x{t:08X}')

print('\nIndirect calls [addr]:')
for t in sorted(c for c in call_targets if isinstance(c, tuple)):
    addr = t[1]
    # Read the IAT entry
    val = u32_va(addr)
    print(f'  [0x{addr:08X}] = 0x{val:08X}')

# ============================================================
# 10. Disassemble the key subroutines
# ============================================================
for target in sorted(c for c in call_targets if isinstance(c, int)):
    if 0x10000 < target < 0x25000:
        disasm_range(target, 0x80, f'Subroutine at 0x{target:08X}')

print('\nDONE')
