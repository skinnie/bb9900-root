#!/usr/bin/env python3 -u
"""Build v8: v7 autoloader + 3rd FW patch (validate_code @ payload 0x18D21C).
Reads autoloader_patched_v7.exe, decompresses embedded zlib blob, patches
8 bytes at 0x18D21C (68 13 00 e3 08 40 2d e9 -> 00 00 a0 e3 1e ff 2f e1),
recompresses (level 6, memLevel 8 like original), writes v8 file if size fits.
"""
import zlib, sys, struct, os

SRC = 'autoloader_patched_v7.exe'
DST = 'autoloader_patched_v8_opencode.exe'
PE_SIZE = 7113728
BLOB_OFF = PE_SIZE + 40
PATCH_OFF = 0x18D21C
OLD = bytes.fromhex('681300e308402de9')
NEW = bytes.fromhex('0000a0e31eff2fe1')

def main():
    with open(SRC, 'rb') as f:
        data = f.read()
    orig_size = len(data)
    blob = data[BLOB_OFF:]
    blob_stripped = blob.rstrip(b'\x00')
    print('src size %d blob %d stripped %d' % (orig_size, len(blob), len(blob_stripped)))
    decomp = bytearray(zlib.decompress(blob_stripped))
    print('decomp len', len(decomp), hex(len(decomp)))
    cur = bytes(decomp[PATCH_OFF:PATCH_OFF+8])
    print('current @%#x: %s' % (PATCH_OFF, cur.hex()))
    if cur != OLD:
        print('UNEXPECTED bytes at patch offset, abort'); return 1
    decomp[PATCH_OFF:PATCH_OFF+8] = NEW
    patched = bytes(decomp)
    co = zlib.compressobj(9, zlib.DEFLATED, 15, 8)
    new_blob = co.compress(patched) + co.flush()
    print('new blob len', len(new_blob), 'old stripped', len(blob_stripped), 'delta', len(new_blob)-len(blob_stripped))
    print('verify decompress...')
    v = zlib.decompress(new_blob)
    print('verify ok:', v == patched)
    if v != patched:
        return 1
    out = bytearray(data[:BLOB_OFF]) + bytearray(new_blob)
    if len(out) > orig_size:
        print('TOO LARGE: %d > %d (need to save %d bytes)' % (len(out), orig_size, len(out)-orig_size))
        # still write padded? cannot (size matters)
        return 2
    out += b'\x00' * (orig_size - len(out))
    with open(DST, 'wb') as f:
        f.write(out)
    print('wrote', DST, len(out))
    # sanity: verify patched bytes in output
    with open(DST, 'rb') as f:
        d2 = f.read()
    b2 = d2[BLOB_OFF:].rstrip(b'\x00')
    dd = zlib.decompress(b2)
    print('final check @0x18D21C:', dd[PATCH_OFF:PATCH_OFF+8].hex(),
          '@0x1AC478:', dd[0x1AC478:0x1AC480].hex(),
          '@0x1AD438:', dd[0x1AD438:0x1AD440].hex())
    # also confirm PE patches in output same as v7
    same_pe = d2[:BLOB_OFF] == data[:BLOB_OFF]
    print('PE region identical to v7:', same_pe)
    return 0

if __name__ == '__main__':
    sys.exit(main())
