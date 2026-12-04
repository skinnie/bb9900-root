#!/usr/bin/env python3.12
"""Reverse-engineer RimUsb.sys — the BlackBerry USB kernel driver.

Goal: find which USB endpoint each IOCTL (0x222038, 0x222044, 0x222048)
maps to, and how the driver selects pipes during initialization.

RimUsb.sys is a WDF/KMDF driver (v1.7). Key WDF functions to find:
- WdfUsbTargetPipeGetInformation → pipe type/endpoint address
- WdfUsbInterfaceGetConfiguredPipe → pipe selection by index
- WdfUsbTargetPipeSendUrbSynchronously or WdfRequestSend → USB I/O
- WdfIoQueueCreate → I/O queue setup
- EvtIoDeviceControl → IOCTL handler
"""
import struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

DRIVER_PATH = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/RimUsb.sys'

with open(DRIVER_PATH, 'rb') as f:
    PE = f.read()

# Parse PE headers
e_lfanew = struct.unpack_from('<I', PE, 0x3C)[0]
coff_off = e_lfanew + 4
num_sections = struct.unpack_from('<H', PE, coff_off + 2)[0]
opt_off = coff_off + 20
opt_size = struct.unpack_from('<H', PE, coff_off + 16)[0]
IMAGE_BASE = struct.unpack_from('<I', PE, opt_off + 28)[0]
print(f'ImageBase: 0x{IMAGE_BASE:08X}')
print(f'Sections: {num_sections}')

# Parse sections
sections = []
sec_off = opt_off + opt_size
for i in range(num_sections):
    name = PE[sec_off:sec_off+8].rstrip(b'\x00').decode('ascii', errors='replace')
    vsize = struct.unpack_from('<I', PE, sec_off + 8)[0]
    rva = struct.unpack_from('<I', PE, sec_off + 12)[0]
    rawsize = struct.unpack_from('<I', PE, sec_off + 16)[0]
    rawoff = struct.unpack_from('<I', PE, sec_off + 20)[0]
    sections.append((name, rva, vsize, rawoff, rawsize))
    print(f'  {name:8s} RVA=0x{rva:08X} VSize=0x{vsize:05X} Raw=0x{rawoff:08X} RawSz=0x{rawsize:05X}')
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
# 1. Find all string references (ASCII in .rdata/.data)
# ============================================================
print('\n=== Interesting strings ===')
# Scan entire PE for ASCII strings related to USB/IOCTL/pipe
for section_name, srva, vsize, rawoff, rawsize in sections:
    if section_name in ('.rdata', '.data', 'INIT', 'PAGE'):
        data = PE[rawoff:rawoff+rawsize]
        for keyword in [b'Pipe', b'pipe', b'Endpoint', b'endpoint',
                        b'IOCTL', b'ioctl', b'Bulk', b'bulk',
                        b'Interface', b'Read', b'Write',
                        b'Send', b'Complete', b'Urb', b'URB',
                        b'Serial', b'COM', b'Port',
                        b'RIM', b'Rim', b'BlackBerry',
                        b'Maximum', b'Transfer', b'Error',
                        b'Device', b'Config', b'Select',
                        b'Open', b'Close', b'Create']:
            off = 0
            while True:
                idx = data.find(keyword, off)
                if idx < 0:
                    break
                # Find the full null-terminated string
                start = idx
                while start > 0 and data[start-1] >= 0x20 and data[start-1] < 0x7F:
                    start -= 1
                end = idx
                while end < len(data) and data[end] >= 0x20 and data[end] < 0x7F:
                    end += 1
                s = data[start:end].decode('ascii', errors='replace')
                if len(s) > 4:
                    va = IMAGE_BASE + srva + start
                    print(f'  [{section_name}] 0x{va:08X}: "{s}"')
                off = idx + 1

# ============================================================
# 2. Parse imports — find WDF and NTOSKRNL functions
# ============================================================
print('\n=== Imports ===')
import_rva = struct.unpack_from('<I', PE, opt_off + 104)[0]
if import_rva:
    imp_off = rva2off(import_rva)
    while imp_off and imp_off < len(PE) - 20:
        ilt_rva = struct.unpack_from('<I', PE, imp_off)[0]
        name_rva = struct.unpack_from('<I', PE, imp_off + 12)[0]
        iat_rva = struct.unpack_from('<I', PE, imp_off + 16)[0]
        if name_rva == 0:
            break
        dll_name = read_str(IMAGE_BASE + name_rva)
        print(f'\n  DLL: {dll_name}')
        if ilt_rva:
            toff = rva2off(ilt_rva)
            cur_iat = iat_rva
            count = 0
            while toff and toff < len(PE) - 4:
                entry = struct.unpack_from('<I', PE, toff)[0]
                if entry == 0:
                    break
                if not (entry & 0x80000000):
                    imp_name = read_str(IMAGE_BASE + entry + 2)
                    iat_va = IMAGE_BASE + cur_iat
                    print(f'    {imp_name}: IAT=0x{iat_va:08X}')
                else:
                    ordinal = entry & 0xFFFF
                    iat_va = IMAGE_BASE + cur_iat
                    print(f'    Ordinal {ordinal}: IAT=0x{iat_va:08X}')
                toff += 4
                cur_iat += 4
                count += 1
                if count > 200:
                    break
        imp_off += 20

# ============================================================
# 3. Parse exports
# ============================================================
print('\n=== Exports ===')
export_rva = struct.unpack_from('<I', PE, opt_off + 96)[0]
if export_rva:
    exp_off = rva2off(export_rva)
    if exp_off:
        num_funcs = struct.unpack_from('<I', PE, exp_off + 20)[0]
        num_names = struct.unpack_from('<I', PE, exp_off + 24)[0]
        addr_rva = struct.unpack_from('<I', PE, exp_off + 28)[0]
        names_rva = struct.unpack_from('<I', PE, exp_off + 32)[0]
        ords_rva = struct.unpack_from('<I', PE, exp_off + 36)[0]
        for i in range(min(num_names, 50)):
            name_ptr_off = rva2off(names_rva + i * 4)
            if name_ptr_off:
                name_rva_val = struct.unpack_from('<I', PE, name_ptr_off)[0]
                func_name = read_str(IMAGE_BASE + name_rva_val)
                ord_off = rva2off(ords_rva + i * 2)
                if ord_off:
                    ordinal = struct.unpack_from('<H', PE, ord_off)[0]
                    addr_off = rva2off(addr_rva + ordinal * 4)
                    if addr_off:
                        func_rva = struct.unpack_from('<I', PE, addr_off)[0]
                        print(f'  {func_name}: 0x{IMAGE_BASE + func_rva:08X}')

# ============================================================
# 4. Find IOCTL constants in code
# ============================================================
print('\n=== IOCTL constant references ===')
for ioctl, name in [(0x222038, 'READ_STATUS'), (0x222044, 'READ_DATA'), (0x222048, 'WRITE_DATA')]:
    ioctl_bytes = struct.pack('<I', ioctl)
    for section_name, srva, vsize, rawoff, rawsize in sections:
        data = PE[rawoff:rawoff+rawsize]
        off = 0
        while True:
            idx = data.find(ioctl_bytes, off)
            if idx < 0:
                break
            va = IMAGE_BASE + srva + idx
            print(f'\n  IOCTL 0x{ioctl:X} ({name}) found at VA 0x{va:08X}')
            # Disassemble around it
            disasm_range(va - 32, 96, f'IOCTL {name} context')
            off = idx + 1

# ============================================================
# 5. Find the DriverEntry and trace initialization
# ============================================================
print('\n=== DriverEntry ===')
# In a WDF driver, DriverEntry calls WdfDriverCreate
# The entry point is usually at the AddressOfEntryPoint
entry_rva = struct.unpack_from('<I', PE, opt_off + 16)[0]
entry_va = IMAGE_BASE + entry_rva
print(f'Entry point: 0x{entry_va:08X}')
disasm_range(entry_va, 512, f'DriverEntry at 0x{entry_va:08X}')

# ============================================================
# 6. Find WDF function call sites by scanning for IOCTL patterns
# ============================================================
print('\n=== Scanning for endpoint/pipe selection patterns ===')
# In WDF, pipe info is obtained via:
# - WdfUsbInterfaceGetConfiguredPipe(interface, pipeIndex, &pipeInfo)
# - The pipeInfo.EndpointAddress tells which EP
# Look for small constants 0-7 being pushed (pipe indices)
# near WDF function calls

# Also look for USB_ENDPOINT_DIRECTION_IN (0x80) mask checks
# Pattern: test al, 0x80 or and al, 0x80
for section_name, srva, vsize, rawoff, rawsize in sections:
    if section_name not in ('PAGE', '.text', 'INIT'):
        continue
    data = PE[rawoff:rawoff+rawsize]
    # test al, 0x80
    for pattern, desc in [(b'\xA8\x80', 'test al, 0x80 (EP direction check)'),
                          (b'\x24\x80', 'and al, 0x80 (EP direction mask)'),
                          (b'\x3C\x82', 'cmp al, 0x82 (EP2 IN check)'),
                          (b'\x3C\x02', 'cmp al, 0x02 (EP2 OUT check)'),
                          (b'\x3C\x81', 'cmp al, 0x81 (EP1 IN check)'),
                          (b'\x3C\x01', 'cmp al, 0x01 (EP1 OUT check)')]:
        off = 0
        while True:
            idx = data.find(pattern, off)
            if idx < 0:
                break
            va = IMAGE_BASE + srva + idx
            print(f'\n  {desc} at 0x{va:08X}')
            disasm_range(va - 16, 48)
            off = idx + 1

# ============================================================
# 7. Find USB pipe handle storage
# ============================================================
print('\n=== WDF pipe configuration (looking for pipe count/iteration) ===')
# WdfUsbInterfaceGetNumConfiguredPipes returns pipe count
# Then loop: WdfUsbInterfaceGetConfiguredPipe(intf, i, &info)
# Look for cmp with 8 (8 pipes on interface 0)
for section_name, srva, vsize, rawoff, rawsize in sections:
    if section_name not in ('PAGE', '.text', 'INIT'):
        continue
    data = PE[rawoff:rawoff+rawsize]
    # cmp ..., 8 (number of pipes)
    for pattern, desc in [(b'\x83\xF8\x08', 'cmp eax, 8'),
                          (b'\x83\xFE\x08', 'cmp esi, 8'),
                          (b'\x83\xFB\x08', 'cmp ebx, 8'),
                          (b'\x83\xF9\x08', 'cmp ecx, 8'),
                          (b'\x83\xFA\x08', 'cmp edx, 8'),
                          (b'\x83\xFF\x08', 'cmp edi, 8')]:
        off = 0
        while True:
            idx = data.find(pattern, off)
            if idx < 0:
                break
            va = IMAGE_BASE + srva + idx
            print(f'\n  {desc} at 0x{va:08X}')
            disasm_range(va - 48, 128)
            off = idx + 1

print('\nDONE')
