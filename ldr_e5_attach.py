#!/usr/bin/env python3 -u
"""Attach to EXISTING 0fca:8001 RAMLoader on X230, proper B0 handshake, then probe E4/E5 CREAD."""
import os, sys, time, struct, binascii
sys.path.insert(0, '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
import usb.core, usb.util
import bb_ramload as R

def log(*a): print(time.strftime('%H:%M:%S'), *a, flush=True)

def rl_pkt(sock, cmd, params=b''):
    body = struct.pack('<HH', 8 + len(params), cmd) + params
    crc = binascii.crc32(body) & 0xffffffff
    return struct.pack('<HH', sock, 12 + len(params)) + body + struct.pack('<I', crc)

def parse(frame):
    if not frame or len(frame) < 12: return None
    cmd = struct.unpack_from('<H', frame, 6)[0]
    payload = frame[8:-4]
    return cmd, payload, frame

def read_full(bb, tmo=6.0):
    end = time.time() + tmo
    buf = b''; size = None
    while time.time() < end:
        r = bb.rx(400)
        if r is None: continue
        if size is None:
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
                continue
            if len(r) < 4: continue
            size = struct.unpack_from('<H', r, 2)[0]
            buf = r
        else:
            buf += r
        if len(buf) >= size:
            return buf
    return None

def xact(bb, ch, cmd, params=b'', tmo=6.0):
    pkt = rl_pkt(ch, cmd, params)
    log("TX cmd=%#06x params=%d pkt=%s" % (cmd, len(params), pkt[:32].hex()))
    try:
        bb.tx(pkt)
    except Exception as e:
        log("  TX EXCEPTION: %s" % e); return None
    got = read_full(bb, tmo)
    if got is None:
        log("  NO REPLY"); return None
    cmd_r, payload, raw = parse(got)
    log("  RX frame_len=%d cmd=%#06x pay_len=%d pay_head=%s pay_tail=%s" % (
        len(raw), cmd_r or 0, len(payload), payload[:64].hex(), payload[-16:].hex()))
    return cmd_r, payload, raw

def main():
    bb = R.BBRam()
    bb.dev = bb.find(0x8001, timeout=5)
    if not bb.dev:
        log("no 0fca:8001 attached"); return 1
    log("dev bus=%d addr=%d" % (bb.dev.bus, bb.dev.address))
    bb.claim(); bb.seq = 0
    bb.handshake(include_extprop=False)
    log("handshake done")
    ch = bb.select_mode(b'RIM-RAMLoader\x00\x00\x00\x00\x01')
    log("select ->", ch)
    if ch is None: return 1
    bb.ch = ch
    log("open_socket:", bb.open_socket(ch))
    for _ in range(5):
        r = bb.rx(200)
        if r is None: break
        log("drain: %s" % r[:60].hex())

    r = xact(bb, ch, 0x00B0, b'\x00'*8, 5.0)
    if not r: log("B0 failed - stopping"); return 1
    r = xact(bb, ch, 0x00B4, b'', 5.0)
    # optional: parse B4 reply
    if r and r[1] and len(r[1]) >= 16:
        log("B4 payload words: " + " ".join(hex(x) for x in struct.unpack_from('<%dI' % min(16, len(r[1])//4), r[1], 0)))
    # E4 init attempts
    for p4 in (struct.pack('<I', 0x4000), b'\x00'*4, b'\x00'):
        r = xact(bb, ch, 0x00E4, p4, 4.0)
        if r: break
    # E5 CREAD attempts
    for addr, size in [(0, 0x100), (0x179*0x10000, 0x100), (0x191*0x10000, 0x100), (0x1000, 0x40)]:
        r = xact(bb, ch, 0x00E5, struct.pack('<II', addr, size), 6.0)
        if r:
            cmd_r, payload, raw = r
            if cmd_r == 0x00E9 and len(payload) >= 4:
                sz = struct.unpack_from('<I', payload, 0)[0]
                log("E5 SUCCESS addr=%#x reqsize=%#x reported=%#x data=%s" % (addr, size, sz, payload[4:68].hex()))
                open('/tmp/opencode/e5_first.bin', 'wb').write(payload[4:])
                break
            else:
                log("E5 non-success cmd=%#06x payload=%s" % (cmd_r or 0, payload[:32].hex()))
    log("done")
    return 0

if __name__ == '__main__':
    sys.exit(main())
