"""Inspect the two archived image containers. All offsets are file offsets."""
import argparse
import struct
from pathlib import Path

PROFILES = {b'5.1.0.276': (12, 0x5b46e4), b'5.1.0.705': (20, 0x5b92c8)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', type=Path)
    parser.add_argument('--records', action='store_true', help='print each candidate row')
    args = parser.parse_args()
    with args.image.open('rb') as f:
        d = f.read(0x600000)
    for version, (base, pos) in PROFILES.items():
        h = base + 0x294
        if d[h:h+12] == version.ljust(12, b'\0') and d[base:base+4] == bytes.fromhex('090000ea'):
            break
    else:
        parser.error('unknown header')
    if len(d) < 0x600000:
        parser.error('truncated metadata area')
    print(f'ARM {base:#x}, version @{h:#x} {version.decode()}, length word {struct.unpack_from("<I", d, base-8)[0]:#x}')
    fields = struct.unpack_from('<4H3I2H', d, h+12)
    for off, value in zip([12,14,16,18,20,24,28,32,34], fields):
        print(f'{h+off:#x} = {value:#06x}')
    targets = fields[4:7]
    for label, p, size in zip('ABC', targets, (56,32,32)):
        if p+size+base > len(d):
            parser.error('target outside inspected area')
        print(f'{label} raw @{p:#x} ({size} byte sample) {d[p:p+size].hex()}')
        print(f'  ARM-relative @{p+base:#x} {d[p+base:p+base+8].hex()}')
    # Empirical boundaries in the matched region, independent of A/B/C.
    for count in (510, 1008, 510):
        start = pos + 4
        end = start + 32*count
        if d[pos:start] != b'\x02\0\0\0' or d[end:end+4] != b'\x02\0\0\0':
            parser.error(f'unexpected table marker near {pos:#x}')
        rows = list(struct.iter_unpack('<28sI', d[start:end]))
        values = [v for _, v in rows]
        print(f'[{start:#x},{end:#x}) rows={count} last word={min(values)}..{max(values)}')
        for i, (blob, v) in enumerate(rows):
            at = start + i*32
            hits = [f'{name}+offset {p-at:#x}' for name,p in zip('ABC', targets) if at <= p < at+32]
            if args.records or hits:
                print(f'  {i} @{at:#x} {blob.hex()} {v:#x}', *hits)
        pos = end


if __name__ == '__main__':
    main()
