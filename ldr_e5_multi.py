#!/usr/bin/env python3 -u
import os, sys, time, struct, binascii
sys.path.insert(0, '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
import usb.core, usb.util
import bb_ldr_group as G
R = G.R

def log(*a): print(time.strftime('%H:%M:%S'), *a, flush=True)

def rl_pkt(sock, cmd, params=b''):
    body = struct.pack('<HH', 8 + len(params), cmd) + params
    crc = binascii.crc32(body) & 0xffffffff
    return struct.pack('<HH', sock, 12 + len(params)) + body + struct.pack('<I', crc)

def parse(f):
    if not f or len(f) < 12: return None
    return struct.unpack_from('<H', f, 6)[0], f[8:-4], f

def read_full(bb, tmo=5.0):
    end = time.time() + tmo; buf = b''; size = None
    while time.time() < end:
        r = bb.rx(400)
        if r is None: continue
        if size is None:
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13: continue
            if len(r) < 4: continue
            size = struct.unpack_from('<H', r, 2)[0]; buf = r
        else:
            buf += r
        if len(buf) >= size: return buf
    return None

def xact(bb, ch, cmd, params=b'', tmo=5.0):
    pkt = rl_pkt(ch, cmd, params)
    try: bb.tx(pkt)
    except Exception as e:
        log("TXEXC cmd=%#x: %s" % (cmd, e)); return None
    got = read_full(bb, tmo)
    if got is None:
        log("cmd=%#06x params=%s -> NO REPLY" % (cmd, params.hex())); return None
    c, pl, raw = parse(got)
    log("cmd=%#06x params=%s -> rx cmd=%#06x len=%d head=%s" % (cmd, params.hex(), c or 0, len(pl), pl[:40].hex()))
    return c, pl, raw

def main():
    bb = R.BBRam()
    bb.dev = bb.find(0x8001, timeout=5)
    if not bb.dev: log("no 8001"); return 1
    log("dev bus=%d addr=%d" % (bb.dev.bus, bb.dev.address))
    bb.claim(); bb.seq = 0
    bb.handshake(include_extprop=False)
    ch = bb.select_mode(b'RIM-RAMLoader\x00\x00\x00\x00\x01')
    log("select ->", ch)
    if ch is None: return 1
    bb.ch = ch
    log("open:", bb.open_socket(ch))
    for _ in range(5):
        r = bb.rx(200)
        if r is None: break
        log("drain: %s" % r[:60].hex())
    r = xact(bb, ch, 0x00B0, b'\x00'*8)
    if not r: return 1
    r = xact(bb, ch, 0x00B4, b'')
    if r and r[1]:
        pl = r[1]
        n = min(len(pl)//4, 40)
        log("B4 u32s: " + " ".join("%08x" % x for x in struct.unpack_from('<%dI' % n, pl, 0)))
    # optional E4 init (random-looking reply)
    r = xact(bb, ch, 0x00E4, struct.pack('<I', 0x4000))
    cands = []
    for blk in [0x0, 0x1, 0x6b, 0x179, 0x180, 0x191, 0x193, 0x198, 0x200, 0x598, 0x1000, 0x2007]:
        cands.append(blk << 16)
    cands += [0x0, 0x100, 0x1000, 0x10000, 0x100000, 0x1790000, 0x1910000, 0x1930000, 0x2000000, 0x90000000]
    cands = list(dict.fromkeys(cands))
    for a in cands:
        r = xact(bb, ch, 0x00E5, struct.pack('<II', a, 0x40), 4.0)
        if r and r[0] == 0x00E9:
            pl = r[1]
            sz = struct.unpack_from('<I', pl, 0)[0] if len(pl) >= 4 else None
            log("*** E5 SUCCESS addr=%#x reported=%s data=%s" % (a, hex(sz) if sz is not None else None, pl[4:36].hex()))
            open('/tmp/opencode/e5_ok_%x.bin' % a, 'wb').write(pl[4:])
        # stop after a couple of successes to keep log small? continue all
    log("done")
    return 0

if __name__ == '__main__':
    sys.exit(main())
