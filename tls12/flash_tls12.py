#!/usr/bin/env python3
"""
Flash TLS 1.2 patch to BB 9900 via dload mode.

Writes only the changed bytes (~5 KB total) instead of the full 69 MB firmware.
Device must be in Qualcomm dload mode (VID:PID 05C6:9008).

Uses the same dload protocol as dload_tool.py (unlock + nand_write).

Usage:
    sudo python3 flash_tls12.py --verify     # read-only: check current state
    sudo python3 flash_tls12.py --apply       # write patch to NAND
    sudo python3 flash_tls12.py --revert      # restore original bytes
"""

import sys, os, struct, argparse

sys.path.insert(0, '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
from dload_tool import DloadDevice, DloadProtocol

FW_ORIG = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/firmware/UMTS/rim0x07001204.sfi.bak'
FW_PATCHED = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/firmware/UMTS/rim0x07001204_tls12.sfi'

VA_BASE = 0x40000000
PATCH_BASE = 0x4067B86C
PATCH_SIZE = 0x1800

# 11 firmware branch patches (VA, 4 bytes each)
BRANCH_PATCHES = [
    0x40ED40E6,
    0x40ED40F2,
    0x40ED5270,
    0x40ED53AE,
    0x40ED5B9A,
    0x40ED5EE0,
    0x40ED6B20,
    0x40ED7C42,
    0x40ED7F40,
    0x40ED7FFE,
    0x414C6B98,  # PRF entry -> TLS 1.2 hook
]

def load_patch_data():
    with open(FW_ORIG, 'rb') as f:
        orig = f.read()
    with open(FW_PATCHED, 'rb') as f:
        patched = f.read()

    patches = []

    # Main patch area
    off = PATCH_BASE - VA_BASE
    orig_block = orig[off:off+PATCH_SIZE]
    patch_block = patched[off:off+PATCH_SIZE]
    patches.append(('patch_area', PATCH_BASE, orig_block, patch_block))

    # Branch patches
    for va in BRANCH_PATCHES:
        off = va - VA_BASE
        ob = orig[off:off+4]
        pb = patched[off:off+4]
        patches.append((f'branch_{va:#010x}', va, ob, pb))

    return patches

def verify(proto, patches):
    print("=== VERIFY CURRENT STATE ===")
    patched_count = 0
    orig_count = 0
    unknown_count = 0

    for name, va, orig_bytes, patch_bytes in patches:
        if name == 'patch_area':
            # Just check first 4 bytes (K[0] constant or zeros)
            data = proto.nand_read(va, 4)
            is_patched = data == patch_bytes[:4]
            is_orig = data == orig_bytes[:4]
        else:
            data = proto.nand_read(va, 4)
            is_patched = data == patch_bytes
            is_orig = data == orig_bytes

        if is_patched:
            print(f"  {name}: PATCHED ({data.hex()})")
            patched_count += 1
        elif is_orig:
            print(f"  {name}: ORIGINAL ({data.hex()})")
            orig_count += 1
        else:
            print(f"  {name}: UNKNOWN ({data.hex()})")
            unknown_count += 1

    total = len(patches)
    if patched_count == total:
        print(f"\nAll {total} regions are PATCHED (TLS 1.2 active)")
    elif orig_count == total:
        print(f"\nAll {total} regions are ORIGINAL (TLS 1.0 only)")
    else:
        print(f"\nMIXED STATE: {patched_count} patched, {orig_count} original, {unknown_count} unknown")

def apply_patch(proto, patches):
    print("=== APPLYING TLS 1.2 PATCH ===")

    # Write patch area first (4096 bytes in chunks)
    name, va, _, patch_bytes = patches[0]
    assert name == 'patch_area'
    CHUNK = 256
    for i in range(0, len(patch_bytes), CHUNK):
        chunk = patch_bytes[i:i+CHUNK]
        addr = va + i
        proto.nand_write(addr, chunk)
        if (i // CHUNK) % 4 == 0:
            pct = i * 100 // len(patch_bytes)
            print(f"  patch_area: {pct}% ({i}/{len(patch_bytes)} bytes)", end='\r')
    print(f"  patch_area: 100% ({len(patch_bytes)} bytes)        ")

    # Verify patch area
    verify_data = proto.nand_read(va, 4)
    if verify_data != patch_bytes[:4]:
        print(f"  ERROR: patch area verify failed! Got {verify_data.hex()}")
        return False
    print(f"  patch_area verified: {verify_data.hex()}")

    # Write branch patches
    for name, va, _, patch_bytes in patches[1:]:
        proto.nand_write(va, patch_bytes)
        # Verify
        verify_data = proto.nand_read(va, 4)
        if verify_data != patch_bytes:
            print(f"  ERROR: {name} verify failed! Got {verify_data.hex()}, expected {patch_bytes.hex()}")
            return False
        print(f"  {name}: OK ({patch_bytes.hex()})")

    print("\nPatch applied and verified!")
    return True

def revert_patch(proto, patches):
    print("=== REVERTING TLS 1.2 PATCH ===")

    # Write original bytes for branch patches first (safer order)
    for name, va, orig_bytes, _ in reversed(patches[1:]):
        proto.nand_write(va, orig_bytes)
        verify_data = proto.nand_read(va, 4)
        if verify_data != orig_bytes:
            print(f"  ERROR: {name} revert failed!")
            return False
        print(f"  {name}: reverted ({orig_bytes.hex()})")

    # Write original patch area (zeros)
    name, va, orig_bytes, _ = patches[0]
    CHUNK = 256
    for i in range(0, len(orig_bytes), CHUNK):
        chunk = orig_bytes[i:i+CHUNK]
        addr = va + i
        proto.nand_write(addr, chunk)
    print(f"  patch_area: reverted ({len(orig_bytes)} bytes)")

    print("\nPatch reverted!")
    return True

def main():
    parser = argparse.ArgumentParser(description='Flash TLS 1.2 patch via dload')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--verify', action='store_true', help='Verify current state (read-only)')
    group.add_argument('--apply', action='store_true', help='Apply TLS 1.2 patch')
    group.add_argument('--revert', action='store_true', help='Revert to original')
    args = parser.parse_args()

    patches = load_patch_data()
    print(f"Loaded {len(patches)} patch regions ({sum(len(p[3]) for p in patches)} bytes total)")

    dev = DloadDevice()
    dev.open()
    proto = DloadProtocol(dev)
    proto.unlock()

    if args.verify:
        verify(proto, patches)
    elif args.apply:
        apply_patch(proto, patches)
    elif args.revert:
        revert_patch(proto, patches)

if __name__ == '__main__':
    main()
