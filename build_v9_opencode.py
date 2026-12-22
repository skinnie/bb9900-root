#!/usr/bin/env python3 -u
"""Build v9: v8 autoloader + 4th FW patch (verifySigsBeforeLoad @ payload 0x1ACEAC).
Reads autoloader_patched_v8_opencode.exe, decompresses embedded zlib blob, patches
8 bytes at 0x1ACEAC (f0 4f 2d e9 47 df 4d e2 -> 01 00 a0 e3 1e ff 2f e1),
recompresses (level 9, memLevel 8), pads to exact original size, writes v9 file.
"""
import zlib, sys

SRC = 'autoloader_patched_v8_opencode.exe'
DST = 'autoloader_patched_v9_opencode.exe'
PE_SIZE = 7113728
BLOB_OFF = PE_SIZE + 40
PATCH_OFF = 0x1ACEAC
OLD = bytes.fromhex('f04f2de947df4de2')
NEW = bytes.fromhex('0100a0e31eff2fe1')

def main():
    with open(SRC, 'rb') as f:
        data = f.read()
    orig_size = len(data)
    blob = data[BLOB_OFF:]
    blob_stripped = blob.rstrip(b'\x00')
    decomp = bytearray(zlib.decompress(blob_stripped))
    print('decomp len', len(decomp), hex(len(decomp)))
    cur = bytes(decomp[PATCH_OFF:PATCH_OFF+8])
    print('current @%#x: %s' % (PATCH_OFF, cur.hex()))
    if cur != OLD:
        print('UNEXPECTED bytes at patch offset, abort'); return 1
    # sanity: confirm earlier 3 patches present
    for off, exp in [(0x1AC478, '0100a0e31eff2fe1'), (0x1AD438, '0100a0e31eff2fe1'), (0x18D21C, '0000a0e31eff2fe1')]:
        got = bytes(decomp[off:off+8]).hex()
        print('  check @%#x: %s %s' % (off, got, 'OK' if got == exp else 'MISMATCH'))
        if got != exp:
            return 1
    decomp[PATCH_OFF:PATCH_OFF+8] = NEW
    patched = bytes(decomp)
    co = zlib.compressobj(9, zlib.DEFLATED, 15, 8)
    new_blob = co.compress(patched) + co.flush()
    print('new blob len', len(new_blob), 'old stripped', len(blob_stripped), 'delta', len(new_blob)-len(blob_stripped))
    if zlib.decompress(new_blob) != patched:
        print('verify decompress FAILED'); return 1
    out = bytearray(data[:BLOB_OFF]) + bytearray(new_blob)
    if len(out) > orig_size:
        print('TOO LARGE: %d > %d (need to save %d bytes)' % (len(out), orig_size, len(out)-orig_size))
        return 2
    out += b'\x00' * (orig_size - len(out))
    with open(DST, 'wb') as f:
        f.write(out)
    d2 = open(DST, 'rb').read()
    dd = zlib.decompress(d2[BLOB_OFF:].rstrip(b'\x00'))
    print('wrote', DST, len(d2))
    print('final check @0x1ACEAC:', dd[PATCH_OFF:PATCH_OFF+8].hex())
    print('PE region identical to v8:', d2[:BLOB_OFF] == data[:BLOB_OFF])
    return 0

if __name__ == '__main__':
    sys.exit(main())
