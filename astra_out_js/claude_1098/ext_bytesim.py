#!/usr/bin/env python3
"""Byte-stream simulator + TLS ClientHello-extensions parser for cave_ext (MAIN UPDATE 13).

simulate(cave_bytes) walks the cave's instructions and reconstructs the EXACT extension wire bytes
the cave writes, by interpreting the static writers:
  WS 08 0a 40 12 71 = writeIntegerTwoBytes(stream, V)   -> V as 2 big-endian bytes
  WB 08 0a 40 2c 71 = writeIntegerThreeBytes(stream, V) -> V as 3 big-endian bytes
The pushed V is the immediately-preceding bipush/iipush constant. A host-bytes write (writeByteArray)
is represented as a symbolic HOST marker of unknown length. Non-writer ops (aload_1, goto_w, branches,
getfield/getDomainName, stringlength) do not emit bytes.

parse_extensions(stream) validates: leading 2-byte extensions_length == len(rest); then repeated
[type(2) len(2) data(len)] consuming exactly to the end. Returns the list of (type,len,data) and raises
on any structural mismatch. Known types are named for the report.
"""
import sys, struct
from pathlib import Path
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
from coddis_1098 import decode_insns

WS = bytes.fromhex('080a401271')
WB = bytes.fromhex('080a402c71')
HOST = b'\x00HOST\x00'  # symbolic placeholder for variable host bytes (SNI)

EXT_NAMES = {0x0000: 'server_name', 0x000a: 'supported_groups', 0x000b: 'ec_point_formats',
             0x000d: 'signature_algorithms', 0xff01: 'renegotiation_info', 0x0017: 'extended_master_secret',
             0x0023: 'session_ticket'}


def _pushed_value(ins, idx, cave):
    """Return the int pushed by the instruction at ins[idx] if it is bipush/iipush, else None."""
    p, sz, op, nm, d = ins[idx]
    if nm == 'bipush':
        return cave[p + 1]
    if nm == 'iipush':
        return struct.unpack_from('<i', bytes(cave), p + 1)[0]
    if nm == 'iconst_0':
        return 0
    if nm == 'iconst_1':
        return 1
    return None


def simulate(cave):
    """Reconstruct the wire bytes written by the cave. Returns (stream_bytes, notes)."""
    cave = bytearray(cave)
    ins = list(decode_insns(cave, 0, len(cave)))
    stream = bytearray(); notes = []
    for i, (p, sz, op, nm, d) in enumerate(ins):
        raw = bytes(cave[p:p + sz])
        if nm == 'invokestatic_lib' and raw in (WS, WB):
            width = 2 if raw == WS else 3
            # find the most recent pushed constant before this call (skip the aload_1)
            v = None
            for j in range(i - 1, max(-1, i - 4), -1):
                v = _pushed_value(ins, j, cave)
                if v is not None:
                    break
            if v is None:
                # computed value (e.g. hostlen+N): mark symbolic, cannot know exact
                notes.append(('computed_write', p, width))
                stream += b'\xee' * width    # sentinel for a computed field
            else:
                stream += (v & ((1 << (8 * width)) - 1)).to_bytes(width, 'big')
    return bytes(stream), notes


def parse_extensions(stream, allow_computed=False):
    """Parse [ext_len(2)][type(2) len(2) data]* ; raise on mismatch. Returns list of (type,len,data)."""
    if len(stream) < 2:
        raise ValueError('stream too short for extensions_length')
    ext_len = int.from_bytes(stream[0:2], 'big')
    body = stream[2:]
    if ext_len != len(body):
        raise ValueError('extensions_length %d != actual body %d' % (ext_len, len(body)))
    out = []; i = 0
    while i < len(body):
        if i + 4 > len(body):
            raise ValueError('truncated extension header at %d' % i)
        etype = int.from_bytes(body[i:i + 2], 'big')
        elen = int.from_bytes(body[i + 2:i + 4], 'big')
        data = body[i + 4:i + 4 + elen]
        if len(data) != elen:
            raise ValueError('extension 0x%04x length %d overruns stream (have %d)' % (etype, elen, len(data)))
        out.append((etype, elen, bytes(data)))
        i += 4 + elen
    return out


def report(cave, expect_types=None):
    stream, notes = simulate(cave)
    exts = parse_extensions(stream)
    lines = ['extensions_length=%d, %d extensions:' % (int.from_bytes(stream[0:2], 'big'), len(exts))]
    for t, l, d in exts:
        lines.append('  0x%04x %-22s len=%d data=%s' % (t, EXT_NAMES.get(t, '?'), l, d.hex()))
    ok = True
    if expect_types is not None:
        got = [t for t, _, _ in exts]
        ok = got == expect_types
        lines.append('types %s expected %s -> %s' % (got, expect_types, 'OK' if ok else 'MISMATCH'))
    return ok, '\n'.join(lines), exts


if __name__ == '__main__':
    import emit_ext
    cave = emit_ext.build(0x3f71)
    ok, txt, exts = report(cave, expect_types=[0xff01, 0x000a, 0x000d, 0x000b])
    print(txt)
    print('PARSE+TYPES OK' if ok else 'FAIL')
