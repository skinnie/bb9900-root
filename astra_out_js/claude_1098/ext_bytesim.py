#!/usr/bin/env python3
"""Byte-stream simulator + TLS ClientHello-extensions parser for cave_ext (MAIN UPDATE 13/14).

simulate(cave, host_len) symbolically executes the cave, following its control flow, and reconstructs
the EXACT extension wire bytes it writes for a host name of length `host_len` (host_len=None takes the
null-host / SNI-less branch). It models only the opcodes cave_ext uses:
  aload_0(3f) aload_1(40) aload_3(42) aload_0_getfield(67 +1) iconst_0(23) bipush(24 +1) iipush(26 +4)
  iload_4(3b) istore_4(51) astore_3(58) iadd(7a) stringlength(d9)
  invokevirtual_short de9c = getDomainName (pop recv, push HOST)
  invokevirtual_short de7b = DataBuffer.writeStringBytes(host,0,len) (pop buf,host,0,len; emit host_len bytes)
  WS 08 0a 40 12 71 = writeIntegerTwoBytes(buf,V)  -> V as 2 big-endian bytes
  WB 08 0a 40 2c 71 = writeIntegerThreeBytes(buf,V) -> V as 3 big-endian bytes
  ifnull(9f +s8) goto(a1 +s8) goto_w(a2 +s16)  [goto_w ends the path]
Values on the stack are ints (constants / computed) or the markers 'BUF' and 'HOST'. The host local is
slot3, hostlen slot4. parse_extensions() validates [extlen(2)][type(2) len(2) data]* and raises on mismatch.
"""
import sys, struct
from pathlib import Path
HERE = Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))

WS = bytes.fromhex('080a401271')
WB = bytes.fromhex('080a402c71')

EXT_NAMES = {0x0000: 'server_name', 0x000a: 'supported_groups', 0x000b: 'ec_point_formats',
             0x000d: 'signature_algorithms', 0xff01: 'renegotiation_info', 0x0017: 'extended_master_secret',
             0x0023: 'session_ticket'}

HOST_FILL = 0x48  # 'H' filler for reconstructed host bytes


def simulate(cave, host_len=None):
    """Execute the cave for a host of length host_len (None=null host). Return reconstructed wire bytes."""
    c = bytes(cave)
    pc = 0
    stack = []
    local = {}
    out = bytearray()
    steps = 0
    while pc < len(c):
        steps += 1
        if steps > 100000:
            raise RuntimeError('sim runaway')
        op = c[pc]
        if op == 0x3f:            # aload_0
            stack.append('THIS'); pc += 1
        elif op == 0x40:          # aload_1 (buffer)
            stack.append('BUF'); pc += 1
        elif op == 0x42:          # aload_3 (host)
            stack.append('HOST'); pc += 1
        elif op == 0x67:          # aload_0_getfield <idx>
            stack.append('FIELD'); pc += 2
        elif op == 0x23:          # iconst_0
            stack.append(0); pc += 1
        elif op == 0x24:          # bipush
            stack.append(c[pc + 1]); pc += 2
        elif op == 0x26:          # iipush (signed LE int32)
            stack.append(struct.unpack_from('<i', c, pc + 1)[0]); pc += 5
        elif op == 0x3b:          # iload_4
            stack.append(local.get(4, 0)); pc += 1
        elif op == 0x51:          # istore_4
            local[4] = stack.pop(); pc += 1
        elif op == 0x58:          # astore_3
            local[3] = stack.pop(); pc += 1
        elif op == 0x7a:          # iadd
            bv = stack.pop(); av = stack.pop(); stack.append(av + bv); pc += 1
        elif op == 0xd9:          # stringlength (host -> host_len)
            stack.pop()
            if host_len is None:
                raise ValueError('stringlength on null host reached (should be in SNI branch only)')
            stack.append(host_len); pc += 1
        elif op == 0xde:          # invokevirtual_short <b>
            b = c[pc + 1]; slot = b >> 2; argc = (b & 3) + 1
            if slot == 39:        # getDomainName: pop recv, push host
                stack.pop(); stack.append('HOST')
            elif slot == 30:      # writeStringBytes(host,0,len): pop argc (buf,host,0,len), emit host bytes
                for _ in range(argc):
                    stack.pop()
                out += bytes([HOST_FILL]) * (host_len or 0)
            else:
                for _ in range(argc):
                    stack.pop()
            pc += 2
        elif op == 0x08:          # invokestatic_lib (writers)
            tok = c[pc:pc + 5]
            width = 2 if tok == WS else (3 if tok == WB else None)
            if width is None:
                raise ValueError('unknown static token %s @%d' % (tok.hex(), pc))
            v = stack.pop(); stack.pop()      # pop value, pop BUF
            if not isinstance(v, int):
                raise ValueError('non-int write value %r @%d' % (v, pc))
            out += (v & ((1 << (8 * width)) - 1)).to_bytes(width, 'big')
            pc += 5
        elif op == 0x9f:          # ifnull <s8>
            disp = struct.unpack_from('<b', c, pc + 1)[0]
            ref = stack.pop()
            take = (host_len is None)     # null host -> branch taken
            pc = (pc + 1 + disp) if take else (pc + 2)
        elif op == 0xa1:          # goto <s8>
            disp = struct.unpack_from('<b', c, pc + 1)[0]
            pc = pc + 1 + disp
        elif op == 0xa2:          # goto_w <s16>  -> end of path
            break
        else:
            raise ValueError('unmodeled opcode 0x%02x @%d' % (op, pc))
    return bytes(out)


def parse_extensions(stream):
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
            raise ValueError('extension 0x%04x length %d overruns (have %d)' % (etype, elen, len(data)))
        out.append((etype, elen, bytes(data)))
        i += 4 + elen
    return out


def check_server_name(sn_data, host_len):
    """Validate server_name extension data = list_len(2)=hl+3, name_type 0, name_len(2)=hl, host(hl)."""
    if len(sn_data) != host_len + 5:
        return False, 'sn data len %d != hl+5' % len(sn_data)
    list_len = int.from_bytes(sn_data[0:2], 'big')
    if list_len != host_len + 3:
        return False, 'server_name_list_len %d != hl+3' % list_len
    if sn_data[2] != 0x00:
        return False, 'name_type != 0'
    name_len = int.from_bytes(sn_data[3:5], 'big')
    if name_len != host_len:
        return False, 'name_len %d != hl' % name_len
    if len(sn_data[5:]) != host_len:
        return False, 'host bytes %d != hl' % len(sn_data[5:])
    return True, 'ok'


def report(cave, host_len=None):
    stream = simulate(cave, host_len)
    exts = parse_extensions(stream)
    lines = ['[host_len=%s] extensions_length=%d, %d extensions:'
             % (host_len, int.from_bytes(stream[0:2], 'big'), len(exts))]
    for t, l, d in exts:
        lines.append('  0x%04x %-22s len=%d data=%s' % (t, EXT_NAMES.get(t, '?'), l, d.hex()))
    return exts, '\n'.join(lines)


if __name__ == '__main__':
    import emit_ext
    cave = emit_ext.build(0x3f71)
    print('cave_ext len =', len(cave))
    # no-SNI path
    exts0, t0 = report(cave, host_len=None); print(t0)
    assert [t for t, _, _ in exts0] == [0xff01, 0x000a, 0x000d, 0x000b], 'nosni types'
    # SNI path, several host lengths
    for hl in (3, 11, 200):
        exts, txt = report(cave, host_len=hl); print(txt)
        types = [t for t, _, _ in exts]
        assert types == [0x0000, 0xff01, 0x000a, 0x000d, 0x000b], ('sni types', types)
        ok, msg = check_server_name(dict((t, d) for t, _, d in exts)[0x0000], hl)
        assert ok, msg
    print('ALL PATHS OK')
