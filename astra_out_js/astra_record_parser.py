#!/usr/bin/env python3
"""
astra_record_parser.py — Parse BB 9900 nvs_original.bin and nvs_dump.bin

Parses the device-info and configuration records found in NVS binary dumps
from the BB 9900 (stock 7.1.0.342).  The file format is NOT the NVFF flash
format (cookie 0xa01b5001, 28-byte header) but a higher-level serialization
exported through DFTP or the debug channel.

Also verifies ELF-style hash values used by the native VFS path-record cache.

Usage:  python3 -I astra_record_parser.py [nvs_original.bin] [nvs_dump.bin]
"""

import struct
import sys
import os


# ---------------------------------------------------------------------------
# ELF hash (same algorithm as the BBOS VFS path cache uses)
# ---------------------------------------------------------------------------

def elf_hash(name: str) -> int:
    """Standard ELF hash (SysV), 32-bit unsigned."""
    h = 0
    for c in name:
        h = ((h << 4) + ord(c)) & 0xFFFFFFFF
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g & 0xFFFFFFFF
    return h


def verify_elf_hashes():
    """Verify the three path-record ELF hash values from the live VFS dump."""
    tests = [
        ("media/mmc",     0x0AF43183),
        ("sys/media/mmc", 0x01F641F3),
        ("tmp/mmc12",     0x03644D02),
    ]
    print("=" * 60)
    print("ELF Hash Verification")
    print("=" * 60)
    for name, expected in tests:
        actual = elf_hash(name)
        ok = "MATCH" if actual == expected else "MISMATCH"
        print(f"  {name:20s}  computed=0x{actual:08x}  expected=0x{expected:08x}  {ok}")
    print()


# ---------------------------------------------------------------------------
# CRC-32 (reflected polynomial 0xEDB88320, used by NVFF and DC oracle)
# ---------------------------------------------------------------------------

def crc32_reflected(data: bytes, init: int = 0xFFFFFFFF) -> int:
    """CRC-32 with reflected poly 0xEDB88320, no final XOR."""
    crc = init & 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0xEDB88320
            else:
                crc >>= 1
    return crc & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# NVS binary parser
# ---------------------------------------------------------------------------

def parse_nvs_file(path: str):
    """Parse an NVS binary and print its structure."""
    if not os.path.isfile(path):
        print(f"  File not found: {path}")
        return

    data = open(path, "rb").read()
    size = len(data)
    print(f"  File: {path}")
    print(f"  Size: {size} bytes (0x{size:x})")
    print()

    if size < 4:
        # Minimal file — just show raw bytes
        print(f"  Raw hex: {data.hex()}")
        if data == b"FORM":
            print("  Content: IFF/AIFF 'FORM' magic only — empty or truncated dump.")
        print()
        return

    # --- Check for NVFF header (cookie 0xa01b5001) ---
    cookie = struct.unpack_from("<I", data, 0)[0]
    if cookie == 0xA01B5001:
        print("  Format: NVFF (RIM NvStore flash format)")
        parse_nvff(data)
        return

    # --- Heuristic: device-info + config block format ---
    print("  Format: Device-info record (non-NVFF serialization)")
    parse_device_info(data)


def parse_nvff(data: bytes):
    """Parse a 28-byte NVFF header and data payload."""
    if len(data) < 0x1C:
        print("  ERROR: Too short for NVFF header (need 28 bytes)")
        return

    cookie, length, crc_stored = struct.unpack_from("<III", data, 0)
    reserved = data[0x0C:0x1C]

    print(f"  Cookie:   0x{cookie:08x} (expected 0xa01b5001)")
    print(f"  Length:   0x{length:x} ({length} bytes)")
    print(f"  CRC-32:  0x{crc_stored:08x}")
    print(f"  Reserved: {reserved.hex()}")

    if 0x1C + length > len(data):
        print(f"  WARNING: Data region extends past file end "
              f"(need {0x1C + length}, have {len(data)})")
        payload = data[0x1C:]
    else:
        payload = data[0x1C:0x1C + length]

    crc_computed = crc32_reflected(payload)
    crc_ok = "VALID" if crc_computed == crc_stored else "INVALID"
    print(f"  CRC check: computed=0x{crc_computed:08x} stored=0x{crc_stored:08x} → {crc_ok}")

    if payload:
        print(f"  Payload ({len(payload)} bytes):")
        hexdump(payload, indent=4, max_bytes=256)
    print()


def parse_device_info(data: bytes):
    """
    Parse the device-info + config block format found in nvs_original.bin.

    Layout (observed):
      0x00-0x07  Record header (tag/flags/length)
      0x08-0x0f  Version/build info bytes
      0x10-0x4f  Device name (NUL-padded, 64 bytes)
      0x50-0x5f  Agent identifier (NUL-padded, 16 bytes)
      0x60-0x6f  Build date string (NUL-padded, 16 bytes)
      0x70-0x7f  Build time string (NUL-padded, 16 bytes)
      0x80-0xb3  Configuration block header (offsets, sizes)
      0xb4-0xd1  Tag-value compact table
      0xd2-0xdb  Padding (0xff) + 4-byte checksum/CRC
      0xe0+      Variable-length records (2-byte headers)
    """

    # --- Section 1: Header and device info (0x00-0x7f) ---
    print()
    print("  --- Section 1: Device Info (0x00-0x7f) ---")

    if len(data) >= 8:
        hdr = data[0:8]
        print(f"  Header bytes: {hdr.hex()}")
        # Interpret tentatively
        tag = data[0]
        flags = data[1]
        subtype = struct.unpack_from("<H", data, 2)[0]
        total_len = struct.unpack_from("<I", data, 4)[0]
        print(f"    Tag:     0x{tag:02x} ({tag})")
        print(f"    Flags:   0x{flags:02x}")
        print(f"    Subtype: 0x{subtype:04x}")
        print(f"    Length:  0x{total_len:x} ({total_len}) — "
              f"{'matches file size' if total_len == len(data) else 'does not match file size'}")

    if len(data) >= 0x10:
        ver_bytes = data[0x08:0x10]
        print(f"  Version bytes: {ver_bytes.hex()}")
        # Tentative decode of version fields
        parts = []
        for i in range(0, min(8, len(ver_bytes))):
            parts.append(f"0x{ver_bytes[i]:02x}")
        print(f"    Fields: {', '.join(parts)}")

    if len(data) >= 0x50:
        name = data[0x10:0x50].split(b"\x00")[0].decode("ascii", errors="replace")
        print(f"  Device name: \"{name}\"")

    if len(data) >= 0x60:
        agent = data[0x50:0x60].split(b"\x00")[0].decode("ascii", errors="replace")
        print(f"  Agent: \"{agent}\"")

    if len(data) >= 0x70:
        date = data[0x60:0x70].split(b"\x00")[0].decode("ascii", errors="replace")
        print(f"  Build date: \"{date}\"")

    if len(data) >= 0x80:
        time_s = data[0x70:0x80].split(b"\x00")[0].decode("ascii", errors="replace")
        print(f"  Build time: \"{time_s}\"")

    # --- Section 2: Configuration block header (0x80-0xb3) ---
    if len(data) >= 0xB4:
        print()
        print("  --- Section 2: Config Block Header (0x80-0xb3) ---")
        cfg = data[0x80:0xB4]
        # Parse as 32-bit words
        words = []
        for i in range(0, len(cfg), 4):
            if i + 4 <= len(cfg):
                w = struct.unpack_from("<I", cfg, i)[0]
                words.append(w)
                print(f"    +0x{0x80 + i:02x}: 0x{w:08x} ({w})")

    # --- Section 3: Tag-value table (0xb4-0xd1) ---
    if len(data) >= 0xB6:
        print()
        print("  --- Section 3: Tag-Value Table (0xb4-0xd1) ---")
        off = 0xB4
        entries = []
        while off < min(len(data), 0xD2):
            tag = data[off]
            if tag == 0xFF:
                break
            if off + 1 >= len(data):
                break
            val = data[off + 1]
            entries.append((tag, val))
            off += 2
        for tag, val in entries:
            print(f"    Tag 0x{tag:02x} = 0x{val:02x} ({val})")
        print(f"    ({len(entries)} entries)")

    # --- Padding + potential checksum ---
    if len(data) >= 0xDC:
        pad_region = data[0xD2:0xD8]
        is_ff = all(b == 0xFF for b in pad_region)
        print()
        print(f"  Padding 0xd2-0xd7: {'all 0xff' if is_ff else pad_region.hex()}")
        cksum = struct.unpack_from("<I", data, 0xD8)[0]
        print(f"  Checksum at 0xd8: 0x{cksum:08x}")

        # Try CRC-32 over various regions
        for start, end, label in [
            (0x00, 0xD8, "0x00-0xd7"),
            (0x80, 0xD8, "0x80-0xd7"),
            (0xB4, 0xD8, "0xb4-0xd7"),
            (0x00, 0xD2, "0x00-0xd1"),
        ]:
            if end <= len(data):
                c = crc32_reflected(data[start:end])
                match = " ← MATCH" if c == cksum else ""
                print(f"    CRC-32({label}) = 0x{c:08x}{match}")

    # --- Section 4: Variable-length records (0xe0+) ---
    if len(data) > 0xE0:
        print()
        print("  --- Section 4: Variable-Length Records (0xe0+) ---")
        off = 0xE0
        rec_num = 0
        while off + 4 <= len(data):
            # Check for all-0xff (padding/erased region)
            if data[off] == 0xFF and data[off + 1] == 0xFF:
                remaining = data[off:]
                if all(b == 0xFF for b in remaining):
                    print(f"    [erased padding from 0x{off:x} to end ({len(remaining)} bytes)]")
                    break

            # Try 4-byte record header: tag(1) + flags(1) + length(2) LE
            rec_tag = data[off]
            rec_flags = data[off + 1]
            rec_len = struct.unpack_from("<H", data, off + 2)[0]

            # Sanity: check that the record length is reasonable
            if rec_len == 0 or off + 4 + rec_len > len(data) + 64:
                # Try 2-byte header: tag(1) + length(1)
                rec_len_b = data[off + 1]
                if rec_len_b > 0 and off + 2 + rec_len_b <= len(data):
                    rec_body = data[off + 2:off + 2 + rec_len_b]
                    truncated = rec_len_b > 64
                    show = rec_body[:64]
                    print(f"    Record {rec_num}: tag=0x{rec_tag:02x} len={rec_len_b} "
                          f"data={show.hex()}"
                          f"{'... (truncated)' if truncated else ''}")
                    off += 2 + rec_len_b
                    rec_num += 1
                    continue
                else:
                    # Can't parse further
                    remaining = len(data) - off
                    print(f"    [unparsed: {remaining} bytes from 0x{off:x}]")
                    hexdump(data[off:off + min(64, remaining)], indent=6)
                    break

            rec_body = data[off + 4:off + 4 + rec_len]
            truncated = rec_len > 64
            show = rec_body[:64] if len(rec_body) > 64 else rec_body
            print(f"    Record {rec_num}: tag=0x{rec_tag:02x} flags=0x{rec_flags:02x} "
                  f"len={rec_len} data={show.hex()}"
                  f"{'... (truncated, full={})'.format(rec_len) if truncated else ''}")
            off += 4 + rec_len
            rec_num += 1

    print()


def hexdump(data: bytes, indent: int = 0, max_bytes: int = 256):
    """Print a hex dump with optional truncation."""
    prefix = " " * indent
    show = data[:max_bytes]
    for i in range(0, len(show), 16):
        chunk = show[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"{prefix}{i:04x}: {hex_part:<48s}  {ascii_part}")
    if len(data) > max_bytes:
        print(f"{prefix}... ({len(data) - max_bytes} more bytes)")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    args = sys.argv[1:]
    if not args:
        # Default paths relative to project root
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        args = [
            os.path.join(base, "nvs_original.bin"),
            os.path.join(base, "nvs_dump.bin"),
        ]

    print("=" * 60)
    print("BB 9900 NVS Binary Parser")
    print("=" * 60)
    print()

    for path in args:
        parse_nvs_file(path)
        print("-" * 60)
        print()

    verify_elf_hashes()


if __name__ == "__main__":
    main()
