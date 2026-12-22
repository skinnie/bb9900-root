"""Offline CRC comparison for archived 64 KiB blocks and prefix logs."""
import argparse
import csv
import json
import sys
import zlib

SIZE = 65536
MASK = 0xffffffff
ZERO = bytes(SIZE)


def crc(data, aux=0):
    return zlib.crc32(data, aux ^ MASK) ^ MASK


def read_block(stream):
    data = stream.read(SIZE)
    if len(data) != SIZE:
        raise ValueError("short block")
    return data


def rows(args):
    with open(args.file, 'rb') as stream:
        if args.mode == 'prefix':
            doc = json.load(stream)
            prev = 0
            for i in range(1, len(doc['vals']) + 1):
                data = bytes.fromhex(doc['vals'][str(i)])
                if len(data) != 4:
                    raise ValueError(f"bad prefix {i}")
                current = int.from_bytes(data, 'little')
                yield doc['base'] + i - 1, current ^ crc(ZERO, prev)
                prev = current
        elif args.mode == 'stock':
            stream.seek(12)
            for block in range(0x179, 0x199):
                yield block, crc(read_block(stream))
        else:
            if args.start < 0 or args.count < 1 or not 0 <= args.aux <= MASK:
                raise ValueError("invalid range or initial register")
            stream.seek(args.start * SIZE)
            value = args.aux
            for _ in range(args.count):
                value = crc(read_block(stream), value)
            yield args.start, value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compare', help='per-block JSON for prefix or stock')
    modes = parser.add_subparsers(dest='mode', required=True)
    for mode in ('prefix', 'stock', 'raw'):
        sub = modes.add_parser(mode)
        sub.add_argument('file')
    for name, default in [('start', 0), ('count', 1), ('aux', 0)]:
        sub.add_argument('--' + name, type=lambda s: int(s, 0), default=default)
    args = parser.parse_args()
    log = None
    if args.compare:
        if args.mode == 'raw':
            parser.error('comparison requires per-block output')
        with open(args.compare) as stream:
            log = json.load(stream)
    writer = csv.writer(sys.stdout, lineterminator='\n')
    writer.writerow(['block', 'crc_u32', 'wire_le', 'capture'])
    for block, value in rows(args):
        wire = value.to_bytes(4, 'little').hex()
        status = ''
        if log is not None:
            entry = log.get(str(block), '')
            status = 'unavailable'
            if entry.startswith('cmd=0x00cc pl='):
                status = 'match' if entry.split('pl=')[1] == wire else 'different'
        writer.writerow([hex(block), f'{value:08x}', wire, status])


if __name__ == '__main__':
    main()
