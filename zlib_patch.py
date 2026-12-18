#!/usr/bin/env python3
"""
zlib_patch.py - Surgical one-byte patch in a zlib-compressed autoloader blob.

Two strategies:
  --mode simple       Full recompress with matching params (level 6, memLevel 8).
                      Deterministic: first 882,590 bytes match v6 automatically.
  --mode incremental  Splice at deflate block boundary via ctypes Z_BLOCK.
                      Keeps original compressed bytes up to the last deflate
                      block BEFORE the patch offset, then recompresses the
                      remainder with dictionary = last 32 KB of decompressed
                      data before the splice.

Both produce valid zlib streams that decompress to identical patched output.
"""
import argparse, ctypes, ctypes.util, struct, sys, zlib

PE_SIZE      = 7113728
HDR_SIZE     = 40
BLOB_OFF     = PE_SIZE + HDR_SIZE
PATCH_OFFSET = 0x1E68EC
PATCH_OLD    = 0x00
PATCH_NEW    = 0x01

# ---------------------------------------------------------------------------
# ctypes interface to zlib for Z_BLOCK parsing
# ---------------------------------------------------------------------------
Z_OK         = 0
Z_STREAM_END = 1
Z_BLOCK      = 5

class z_stream_s(ctypes.Structure):
    _fields_ = [
        ("next_in",   ctypes.c_void_p),
        ("avail_in",  ctypes.c_uint),
        ("total_in",  ctypes.c_ulong),
        ("next_out",  ctypes.c_void_p),
        ("avail_out", ctypes.c_uint),
        ("total_out", ctypes.c_ulong),
        ("msg",       ctypes.c_char_p),
        ("state",     ctypes.c_void_p),
        ("zalloc",    ctypes.c_void_p),
        ("zfree",     ctypes.c_void_p),
        ("opaque",    ctypes.c_void_p),
        ("data_type", ctypes.c_int),
        ("adler",     ctypes.c_ulong),
        ("reserved",  ctypes.c_ulong),
    ]

def _load_libz():
    path = ctypes.util.find_library('z')
    if not path:
        return None
    lib = ctypes.CDLL(path)
    lib.zlibVersion.restype = ctypes.c_char_p
    return lib

def find_splice_point(raw_deflate, target_decomp):
    """Return (comp_offset, decomp_offset, unused_bits) of the last deflate
    block boundary whose decompressed output ends at or before target_decomp."""
    libz = _load_libz()
    if libz is None:
        sys.exit("Cannot find system zlib for Z_BLOCK parsing")

    strm = z_stream_s()
    ret = libz.inflateInit2_(
        ctypes.byref(strm), ctypes.c_int(-15),
        libz.zlibVersion(), ctypes.c_int(ctypes.sizeof(z_stream_s)))
    assert ret == Z_OK, f"inflateInit2 failed: {ret}"

    in_buf  = ctypes.create_string_buffer(raw_deflate)
    out_buf = ctypes.create_string_buffer(256 * 1024)
    strm.next_in  = ctypes.cast(in_buf, ctypes.c_void_p)
    strm.avail_in = len(raw_deflate)
    total_avail   = strm.avail_in

    best = None          # (comp, decomp, unused_bits)
    decomp_total = 0

    while True:
        strm.next_out  = ctypes.cast(out_buf, ctypes.c_void_p)
        strm.avail_out = 256 * 1024
        ret = libz.inflate(ctypes.byref(strm), Z_BLOCK)
        decomp_total += 256 * 1024 - strm.avail_out

        if ret == Z_STREAM_END:
            break
        assert ret == Z_OK, f"inflate: {ret}"

        if strm.data_type & 128:                       # bit 7 = block boundary
            consumed    = total_avail - strm.avail_in
            unused_bits = strm.data_type & 7
            if decomp_total <= target_decomp:
                best = (consumed, decomp_total, unused_bits)
            if decomp_total > target_decomp + 65536:
                break

    libz.inflateEnd(ctypes.byref(strm))
    return best

# ---------------------------------------------------------------------------
# Simple: full recompress
# ---------------------------------------------------------------------------
def build_simple(blob, patched_decomp):
    co = zlib.compressobj(6, zlib.DEFLATED, 15, 8)
    return co.compress(patched_decomp) + co.flush()

# ---------------------------------------------------------------------------
# Incremental: splice at block boundary
# ---------------------------------------------------------------------------
def build_incremental(blob, patched_decomp):
    zlib_hdr     = blob[:2]
    raw_deflate  = blob[2:]      # strip header; trailing adler32 is harmless here

    # 1. Find block boundary
    sp = find_splice_point(raw_deflate, PATCH_OFFSET)
    if sp is None:
        sys.exit("Could not find a block boundary before the patch offset")
    comp_off, decomp_off, unused_bits = sp
    print(f"  Splice: raw byte {comp_off} (0x{comp_off:X}), "
          f"decomp {decomp_off} (0x{decomp_off:X}), "
          f"unused_bits={unused_bits}")
    print(f"  Bytes until patch: {PATCH_OFFSET - decomp_off}")

    # 2. Keep original raw bytes up to (but not including) the unused bits
    if unused_bits == 0:
        kept = bytearray(raw_deflate[:comp_off])
        transition = bytearray()
    else:
        # Last consumed byte has (8 - unused_bits) used bits in the low end.
        kept = bytearray(raw_deflate[:comp_off - 1])
        partial = raw_deflate[comp_off - 1]
        used_mask = (1 << (8 - unused_bits)) - 1
        partial &= used_mask                            # zero the unused high bits

        # Insert an empty stored block to reach byte alignment.
        # Stored block header: BFINAL=0 (1 bit), BTYPE=00 (2 bits) = 3 bits "000"
        # packed LSB-first starting at the current bit position.
        bit_pos  = 8 - unused_bits                      # first free bit
        bit_buf  = partial
        bit_count = bit_pos
        # 3 header bits: BFINAL=0, BTYPE=00
        for _ in range(3):
            bit_count += 1
        # (all three bits are 0, so bit_buf doesn't change)
        # Pad to byte boundary
        while bit_count % 8 != 0:
            bit_count += 1
        # Emit bytes
        transition = bytearray()
        n_bytes = bit_count // 8
        for b in range(n_bytes):
            transition.append((bit_buf >> (b * 8)) & 0xFF)
        # Empty stored block body: LEN=0, NLEN=0xFFFF
        transition += struct.pack('<HH', 0x0000, 0xFFFF)

    print(f"  Kept: {len(kept)} full bytes + {len(transition)} transition bytes")

    # 3. Recompress the tail with correct dictionary
    dict_start = max(0, decomp_off - 32768)
    dictionary = patched_decomp[dict_start:decomp_off]
    tail_data  = patched_decomp[decomp_off:]
    co = zlib.compressobj(6, zlib.DEFLATED, -15, 8, zdict=dictionary)
    tail_comp = co.compress(tail_data) + co.flush()
    print(f"  Recompressed tail: {len(tail_comp)} bytes "
          f"(covers {len(tail_data)} decompressed bytes)")

    # 4. Assemble: zlib_header + kept + transition + tail + adler32
    new_adler = zlib.adler32(patched_decomp) & 0xFFFFFFFF
    new_blob  = (bytes(zlib_hdr)
                 + bytes(kept)
                 + bytes(transition)
                 + tail_comp
                 + struct.pack('>I', new_adler))
    return new_blob

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="Patch one byte in an autoloader's zlib blob")
    ap.add_argument('input',  help="Input autoloader (e.g. v6_full.exe)")
    ap.add_argument('output', help="Output autoloader path")
    ap.add_argument('--mode', choices=['simple', 'incremental'], default='simple',
                    help="Compression strategy (default: simple)")
    ap.add_argument('--offset', type=lambda x: int(x, 0), default=PATCH_OFFSET,
                    help=f"Decompressed offset to patch (default: 0x{PATCH_OFFSET:X})")
    ap.add_argument('--old', type=lambda x: int(x, 0), default=PATCH_OLD,
                    help=f"Expected old byte value (default: 0x{PATCH_OLD:02X})")
    ap.add_argument('--new', type=lambda x: int(x, 0), default=PATCH_NEW,
                    help=f"New byte value (default: 0x{PATCH_NEW:02X})")
    args = ap.parse_args()

    # Read
    print(f"Reading {args.input}...")
    with open(args.input, 'rb') as f:
        data = f.read()
    orig_size = len(data)
    print(f"  Size: {orig_size} bytes")

    blob = data[BLOB_OFF:]
    # Strip trailing null padding to get the actual zlib stream
    blob_stripped = blob.rstrip(b'\x00')
    print(f"  Blob: {len(blob)} total, {len(blob_stripped)} zlib stream")

    # Decompress
    print("Decompressing...")
    decomp = bytearray(zlib.decompress(blob_stripped))
    print(f"  Decompressed: {len(decomp)} bytes")

    # Verify and patch
    actual = decomp[args.offset]
    if actual != args.old:
        print(f"  WARNING: byte at 0x{args.offset:X} is 0x{actual:02X}, "
              f"expected 0x{args.old:02X}")
    decomp[args.offset] = args.new
    print(f"  Patched 0x{args.offset:X}: 0x{actual:02X} -> 0x{args.new:02X}")
    patched = bytes(decomp)

    # Recompress
    print(f"\nRecompressing (mode={args.mode})...")
    if args.mode == 'simple':
        new_blob = build_simple(blob_stripped, patched)
    else:
        new_blob = build_incremental(blob_stripped, patched)

    # Verify decompression
    print("\nVerifying...")
    verify = zlib.decompress(new_blob)
    if verify != patched:
        for i in range(min(len(verify), len(patched))):
            if verify[i] != patched[i]:
                sys.exit(f"MISMATCH at 0x{i:X}: got 0x{verify[i]:02X}, "
                         f"expected 0x{patched[i]:02X}")
        sys.exit(f"Length mismatch: {len(verify)} vs {len(patched)}")
    print("  Decompression verify: OK")

    # Compare with original
    orig_stripped = blob_stripped
    match = 0
    for i in range(min(len(new_blob), len(orig_stripped))):
        if new_blob[i] != orig_stripped[i]:
            break
        match += 1
    print(f"  Bytes matching original: {match} / {len(orig_stripped)} "
          f"({match/len(orig_stripped)*100:.2f}%)")
    print(f"  First divergence at blob byte {match} (0x{match:X})")

    # Build output
    pe_and_header = data[:BLOB_OFF]
    out = bytearray(pe_and_header) + bytearray(new_blob)
    if len(out) < orig_size:
        pad = orig_size - len(out)
        out += b'\x00' * pad
        print(f"  Padded {pad} null bytes to match original size")
    elif len(out) > orig_size:
        sys.exit(f"OUTPUT TOO LARGE: {len(out)} > {orig_size} by {len(out)-orig_size}")

    print(f"\n  Original: {orig_size} bytes")
    print(f"  Output:   {len(out)} bytes")
    assert len(out) == orig_size

    with open(args.output, 'wb') as f:
        f.write(out)
    print(f"\nWritten: {args.output}")


if __name__ == '__main__':
    main()
