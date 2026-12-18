#!/usr/bin/env python3
"""Clear secureIndex to 255 on all class-defs in a BlackBerry COD sib file,
and strip signature blocks.  This removes the class-level API access control
gate so that unsigned modules can reference these classes without VerifyError.

Usage:
    python3 clear_secure_index.py <input.cod> <output.cod>
    python3 clear_secure_index.py --batch <dir_in> <dir_out>

COD format:
  File header: 44 bytes (0x2C)
  Code section: header[0x26] bytes
  Data section: header[0x28] bytes, starts at 0x2C + codeSize
  Signature blocks: everything after data section

Data section class-def access:
  data[+5] = num_cdef (u8)
  data[+52] = array of num_cdef u16 offsets (data-section-relative)
  Each class-def record: 40 bytes, secureIndex at +0x0E (u16 LE)

secureIndex values: 0-4 = requires specific RIM signing key, 255 = unrestricted.
"""

import struct
import sys
from pathlib import Path

HEADER_LEN = 0x2C
FLASH_ID = 0xFFFFC0DE & 0xFFFFFFFF


def patch_sib(data: bytes, keep_sigs: bool = False) -> tuple[bytes, int, int]:
    """Patch a single COD sib: clear all secureIndex to 255.
    If keep_sigs=False (default), strip signature blocks.
    If keep_sigs=True, keep them (needed for modules with native methods).
    Returns (patched_bytes, num_classdefs_patched, num_already_255).
    """
    raw = bytearray(data)

    flash = struct.unpack_from("<I", raw, 0)[0]
    if flash != FLASH_ID:
        raise ValueError(f"not a COD file (flashId=0x{flash:08X})")

    code_size = struct.unpack_from("<H", raw, 0x26)[0]
    data_size = struct.unpack_from("<H", raw, 0x28)[0]
    data_off = HEADER_LEN + code_size

    num_cdef = raw[data_off + 5]
    patched = 0
    already = 0

    for i in range(num_cdef):
        tbl_pos = data_off + 52 + i * 2
        cd_data_rel = struct.unpack_from("<H", raw, tbl_pos)[0]
        cd_abs = data_off + cd_data_rel
        sec = struct.unpack_from("<H", raw, cd_abs + 0x0E)[0]
        if sec == 255:
            already += 1
        else:
            struct.pack_into("<H", raw, cd_abs + 0x0E, 255)
            patched += 1

    if keep_sigs:
        result = bytes(raw)
    else:
        end_of_data = data_off + data_size
        result = bytes(raw[:end_of_data])
    return result, patched, already


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)

    keep_sigs = "--keep-sigs" in sys.argv
    args = [a for a in sys.argv[1:] if a != "--keep-sigs"]

    if args[0] == "--batch":
        if len(args) != 3:
            print("Usage: --batch [--keep-sigs] <dir_in> <dir_out>")
            sys.exit(1)
        dir_in = Path(args[1])
        dir_out = Path(args[2])
        dir_out.mkdir(parents=True, exist_ok=True)

        for f in sorted(dir_in.glob("*.cod")):
            data = f.read_bytes()
            patched, n_patched, n_already = patch_sib(data, keep_sigs=keep_sigs)
            out = dir_out / f.name
            out.write_bytes(patched)
            sig_stripped = len(data) - len(patched)
            mode = "sigs kept" if keep_sigs else f"{sig_stripped} sig bytes stripped"
            print(f"{f.name}: {n_patched} cleared, {n_already} already 255, "
                  f"{mode} -> {out}")
    else:
        inp = Path(args[0])
        outp = Path(args[1])
        data = inp.read_bytes()
        patched, n_patched, n_already = patch_sib(data, keep_sigs=keep_sigs)
        outp.write_bytes(patched)
        sig_stripped = len(data) - len(patched)
        mode = "sigs kept" if keep_sigs else f"{sig_stripped} sig bytes stripped"
        print(f"{n_patched} cleared, {n_already} already 255, {mode} -> {outp}")


if __name__ == "__main__":
    main()
