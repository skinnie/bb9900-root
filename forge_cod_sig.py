#!/usr/bin/env python3
"""
Forge signature sections on a COD file.
Appends fake signature blocks with the right key IDs.
The question: does the JVM verify the crypto, or just check key ID presence?
"""
import struct, sys, os, shutil

SIGS = [
    (0x00545252, "RRT"),
    (0x00494352, "ICR"),
    (0x00524352, "RCR"),
    (0x00424252, "RBB"),
    (0x00000033, "key0x33"),
]

def make_sig_block(key_id):
    marker = b'\x01\x00'
    length = b'\x84\x00'  # 132 = 4 (key_id) + 128 (sig)
    kid = struct.pack('<I', key_id)
    fake_sig = os.urandom(128)
    return marker + length + kid + fake_sig

def main():
    src = sys.argv[1] if len(sys.argv) > 1 else "nvshack/out/nvshack.cod"
    dst = sys.argv[2] if len(sys.argv) > 2 else "nvshack/out/nvshack_signed.cod"

    with open(src, 'rb') as f:
        data = f.read()

    print(f"Original: {len(data)} bytes")

    # Append all signature blocks
    for key_id, name in SIGS:
        block = make_sig_block(key_id)
        data += block
        print(f"  Added {name} (0x{key_id:08x}): {len(block)} bytes")

    with open(dst, 'wb') as f:
        f.write(data)

    print(f"Forged: {len(data)} bytes → {dst}")

    # Verify
    print("\nVerify signature blocks in output:")
    for i in range(len(data) - 4):
        if data[i:i+2] == b'\x01\x00' and data[i+2:i+4] == b'\x84\x00':
            kid = struct.unpack_from('<I', data, i+4)[0]
            name = next((n for k, n in SIGS if k == kid), f"0x{kid:08x}")
            print(f"  offset 0x{i:04x}: {name} (0x{kid:08x})")

if __name__ == '__main__':
    main()
