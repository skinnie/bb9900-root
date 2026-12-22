#!/usr/bin/env python3 -u
"""E5 CREAD raw-flash-read probe via 0fca:0001 BootROM -> LDRAppend -> 0fca:8001 RAMLoader.

Brings up the signed RAMLoader exactly like bb_ldr_group.py (no NAND writes),
then sends sock-2 opcode 0xE5 (CREAD: raw flash read) and prints the reply.
Usage:
  # device in 0fca:0001: plug into X230 (BootROM window ~10s)
  python3 -u ldr_cread_probe.py
Env:
  BB_NOWAIT=1  skip disappear-wait
  E5_PREAMBLE=1 replay pcap sock-2 preamble (frames <10548) before probing
  E5_ADDR=0x0  E5_SIZE=0x100   (defaults; read 256 B at byte addr 0)
"""
import os, sys, time, struct, binascii
sys.path.insert(0, '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
import usb.core, usb.util
import bb_ldr_group as G
R = G.R
log = G.log

def rl_pkt(sock, cmd, params=b''):
    body = struct.pack('<HH', 8 + len(params), cmd) + params
    crc = binascii.crc32(body) & 0xffffffff
    return struct.pack('<HH', sock, 12 + len(params)) + body + struct.pack('<I', crc)

def read_full(bb, tmo=8.0):
    end = time.time() + tmo
    buf = b""; size = None
    while time.time() < end:
        r = bb.rx(500)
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

def drain(bb, tag='', quiet=0.3, max_total=1.0):
    t0 = time.time(); last = time.time()
    while time.time() - t0 < max_total and time.time() - last < quiet:
        r = bb.rx(150)
        if r is None: continue
        last = time.time()
        log("drain[%s]: len=%d %s" % (tag, len(r), r[:48].hex()))

def parse_reply(frame):
    if not frame or len(frame) < 12:
        return None, b'', frame
    cmd = struct.unpack_from('<H', frame, 6)[0]
    payload = frame[8:-4] if len(frame) >= 12 else b''
    return cmd, payload, frame

def e5_try(bb, ch, addr, size, tag=''):
    params = struct.pack('<II', addr, size)
    pkt = rl_pkt(ch, 0x00E5, params)
    log("E5 %s addr=%#x size=%#x tx=%s" % (tag, addr, size, pkt.hex()))
    bb.tx(pkt)
    got = read_full(bb, 8.0)
    if not got:
        log("E5 %s -> NO REPLY" % tag); return None
    cmd, payload, raw = parse_reply(got)
    log("E5 %s -> frame len=%d cmd=%#06x payload_len=%d head=%s tail=%s" % (
        tag, len(raw), cmd or 0, len(payload), payload[:32].hex(), payload[-16:].hex()))
    return cmd, payload, raw

def main():
    # ---- 1. wait for BootROM 0001 ----
    bb = R.BBRam()
    if not os.environ.get('BB_NOWAIT'):
        log("waiting for fresh 0fca:0001 (device disappear then appear) ...")
        t0 = time.time()
        while time.time() - t0 < 30:
            if usb.core.find(idVendor=0x0fca) is None: break
            time.sleep(0.2)
    for _ in range(60):
        bb.dev = bb.find(0x0001, timeout=28800)
        if not bb.dev:
            log("ERROR: no 0fca:0001"); return 1
        log("found 0001 at bus %d addr %d" % (bb.dev.bus, bb.dev.address))
        try:
            bb.claim(); break
        except Exception as e:
            log("claim failed (%s), retrying ..." % e); time.sleep(0.3); bb.dev = None
    else:
        log("ERROR: could not claim 0001"); return 1
    bb.seq = 0
    bb.handshake(include_extprop=False)
    log("handshake done")
    ch = bb.select_mode(b'RIM-BootLoader\x00\x00\x01')
    if ch is None:
        log("ERROR: select RIM-BootLoader rejected"); return 1
    bb.ch = ch
    log("BL channel %d" % ch)
    if not bb.open_socket(ch):
        log("ERROR: open_socket failed"); return 1
    bb.bl_handshake(); bb.bl_flash_info()

    def _upload_exact(bbx, ldr_path, base=0x40000000, chunk=256):
        blob = open(ldr_path, 'rb').read()
        total = len(blob)
        log("  upload %s: %d bytes" % (ldr_path, total))
        log("  string at 0x19994: %r" % blob[0x19994:0x19994+16])
        ok, _, _, resp, _ = bbx.bl_cmd(0, 0x0009F0, struct.pack('<II', base, total))
        log("  Alloc reply region=0x%06x" % resp)
        ok, _, _, resp, _ = bbx.bl_cmd(1, 0x000DF0, b'')
        log("  Commit reply region=0x%06x" % resp)
        off = 0; seq = 2
        while off < total:
            data = blob[off:off+chunk]
            if not bbx.bl_write_chunk(seq, base + off, data):
                log("  ERROR: write failed at 0x%08x" % (base + off)); return False
            seq = (seq + 1) & 0xFF
            off += len(data)
            if off % (chunk * 64) == 0 or off >= total:
                log("  %d / %d" % (off, total))
        ok, _, _, resp, _ = bbx.bl_cmd(seq, 0x020AF0, b'')
        log("  EOW reply region=0x%06x" % resp)
        seq = (seq + 1) & 0xFF
        # POST-EOW PATCH TEST: overwrite 256-byte chunk covering offset 0x19980, change last char of RIM-RAMLoader -> X
        patch_off = 0x19980
        chunk2 = bytearray(blob[patch_off:patch_off+256])
        pos = 0x19994 - patch_off + 12
        log("  patch byte before=%#x at blob off %#x" % (chunk2[pos], 0x19994+12))
        chunk2[pos] = ord('X')
        try:
            okp = bbx.bl_write_chunk(seq, base + patch_off, bytes(chunk2))
            log("  POST_EOW write_chunk -> %s" % okp)
        except Exception as e:
            log("  POST_EOW write_chunk EXC: %s" % e)
            return False
        seq = (seq + 1) & 0xFF
        log("  JUMP reply region=0x%06x" % resp)
        ok, _, _, resp, _ = bbx.bl_cmd(seq, 0x0205F0, struct.pack('<I', base))
        log("  JUMP reply region=0x%06x" % resp)
        return True

    if not _upload_exact(bb, '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/LDRAppend_full.bin'):
        log("ERROR: LDR upload failed"); return 1
    log("LDR upload + JUMP done")

    # ---- 2. post-JUMP: close socket / wait 8001 ----
    t_end = time.time() + 0.35; got_close = False
    while time.time() < t_end:
        r = bb.rx(500)
        if r is None: continue
        if len(r) >= 5 and r[0] == 0 and r[1] == 0:
            cmd = r[4]
            if cmd == 0x0b:
                chx = r[5] if len(r) > 5 else bb.ch
                fl = r[6] if len(r) > 6 else 0
                sq = r[7] if len(r) > 7 else 0
                try:
                    bb.tx(struct.pack('<BBHBBBB', 0, 0, 8, 0x0c, chx, fl, sq))
                    log("device CLOSE_SOCKET -> replied CLOSED_SOCKET")
                except Exception as e:
                    log("CLOSED_SOCKET reply failed: %s" % e)
                got_close = True; break
            elif cmd == 0x13:
                continue
    if got_close:
        t0 = time.time(); dev = None; pid = 0
        while time.time() - t0 < 20:
            d = usb.core.find(idVendor=0x0fca)
            if d is not None and d.idProduct == 0x8001:
                dev = d; pid = 0x8001; break
            time.sleep(0.1)
        log("8001 wait: dev=%s pid=0x%04x (%.1fs)" % (dev, pid, time.time()-t0))
    else:
        time.sleep(0.05)
        try:
            bb.dev.ctrl_transfer(0x00, 0x09, 0x0000, 0, None, timeout=3000)
        except Exception as e:
            log("SET_CONFIG(0) -> %s" % e)
        time.sleep(1.85)
        log("USBDEVFS_RESET -> %s" % G.dev_reset(bb.dev))
        t0 = time.time(); dev, pid = G.wait_any_rim(20.0)
        log("after reset: dev=%s pid=0x%04x (%.2fs)" % (dev, pid, time.time()-t0))
    if dev is None or pid != 0x8001:
        log("unexpected state (dev=%s pid=0x%04x)" % (dev, pid)); return 1

    # ---- 3. 8001 RAMLoader handshake/select/open ----
    log("=== 0fca:8001 RAMLoader present ===")
    try: usb.util.dispose_resources(dev)
    except Exception: pass
    bb.dev = usb.core.find(idVendor=0x0fca, idProduct=0x8001)
    try: bb.claim()
    except Exception as e: log("claim: %s" % e)
    bb.seq = 0
    bb.handshake(include_extprop=False)
    ch = bb.select_mode(b'RIM-RAMLoader\x00\x00\x00\x00\x01')
    log("select RIM-RAMLoader -> %s" % ch)
    if ch is None:
        log("old name failed, trying patched name RIM-RAMLoadeX ...")
        ch = bb.select_mode(b'RIM-RAMLoadeX\x00\x00\x00\x00\x01')
        log("select RIM-RAMLoadeX -> %s" % ch)
    if ch is None: return 1
    bb.ch = ch
    log("open_socket: %s" % bb.open_socket(ch))
    if os.environ.get('STOP_AFTER_SELECT'):
        log('SELECT_OK'); return 0
    drain(bb, 'init')

    # ---- 3b. mandatory RAMLoader B0 handshake (8 zero bytes -> D0) ----
    try:
        pkt = rl_pkt(ch, 0x00B0, b'\x00'*8)
        log("B0 tx %s" % pkt.hex())
        bb.tx(pkt); got = read_full(bb, 6.0)
        if got:
            cmd, payload, raw = parse_reply(got)
            log("B0 reply frame len=%d cmd=%#06x payload_len=%d hex=%s" % (len(raw), cmd or 0, len(payload), payload[:64].hex()))
        else:
            log("B0 NO REPLY -> abort"); return 1
        drain(bb, 'post-b0', quiet=0.2, max_total=0.5)
    except Exception as e:
        log("B0 exception: %s" % e); return 1

    # ---- 4. optional pcap preamble replay (frames <10548) ----
    if os.environ.get('E5_PREAMBLE'):
        log("replaying pcap sock-2 preamble ...")
        nre = 0
        for line in open('/tmp/opencode/ram_out.txt', errors='replace'):
            parts = line.split('\t')
            if len(parts) != 2: continue
            try:
                fn = int(parts[0])
            except: continue
            if fn >= 10548: continue
            b = bytes.fromhex(parts[1].strip())
            if len(b) >= 8 and struct.unpack_from('<H', b, 0)[0] == 2:
                try: bb.tx(b)
                except Exception as e:
                    log("preamble tx err frame %d: %s" % (fn, e)); break
                got = read_full(bb, 8.0)
                nre += 1
                if got is None:
                    log("preamble frame %d cmd %#x -> NO REPLY" % (fn, struct.unpack_from('<H', b, 6)[0])); break
        drain(bb, 'post-pre', quiet=0.5, max_total=2.0)
        log("preamble sent: %d frames" % nre)

    # ---- 5. optional B4 flash-region query ----
    try:
        pkt = rl_pkt(ch, 0x00B4, b'')
        log("B4 tx %s" % pkt.hex())
        bb.tx(pkt); got = read_full(bb, 6.0)
        if got:
            cmd, payload, raw = parse_reply(got)
            log("B4 reply frame len=%d cmd=%#06x payload_len=%d hex=%s" % (len(raw), cmd or 0, len(payload), payload[:200].hex()))
        else:
            log("B4 NO REPLY")
        drain(bb, 'post-b4')
    except Exception as e:
        log("B4 exception: %s" % e)

    # ---- 6. E4 init + E5 CREAD attempts (scan if E5_SCAN) ----
    try:
        pkt = rl_pkt(ch, 0x00E4, struct.pack('<I', 0x4000))
        log("E4 tx %s" % pkt.hex())
        bb.tx(pkt); got = read_full(bb, 5.0)
        if got:
            cmd, payload, raw = parse_reply(got)
            log("E4 reply frame len=%d cmd=%#06x payload_len=%d hex=%s" % (len(raw), cmd or 0, len(payload), raw[:80].hex()))
        else:
            log("E4 NO REPLY")
        drain(bb, 'post-e4', quiet=0.2, max_total=0.5)
    except Exception as e:
        log("E4 exception: %s" % e)

    if os.environ.get('E5_SCAN'):
        blocks = [0x0,0x1,0x9,0x48,0x49,0x6b,0xc8,0xc9,0x148,0x149,0x178,0x179,0x180,0x191,0x193,0x198,0x200,0x48b,0x48c,0x597,0x598,0x1000,0x2007]
        cands = []
        for b in blocks:
            cands.append(('blk', b))
            cands.append(('blk<<16', b<<16))
        for a in [0x100, 0x1000, 0x18000C, 0x1AD438, 0x20000C, 0x90000000]:
            cands.append(('misc', a))
        seen=set()
        for tag, a in cands:
            if a in seen: continue
            seen.add(a)
            try:
                r = e5_try(bb, ch, a, 0x40, tag)
                drain(bb, 'post-e5', quiet=0.15, max_total=0.4)
                if r and r[0] == 0x00E9:
                    cmd, payload, raw = r
                    rsz = struct.unpack_from('<I', payload, 0)[0] if len(payload)>=4 else None
                    log("*** E5 SCAN SUCCESS at %s %#x reported=%s data=%s" % (tag, a, rsz, payload[4:36].hex()))
                    open('/tmp/opencode/e5_ok_%x.bin' % a, 'wb').write(payload[4:])
                    break
            except Exception as e:
                log("E5 %s %#x exception: %s" % (tag, a, e))
                break
    else:
        addr = int(os.environ.get('E5_ADDR', '0x0'), 0)
        size = int(os.environ.get('E5_SIZE', '0x100'), 0)
        try:
            r = e5_try(bb, ch, addr, size, 'single')
            drain(bb, 'post-e5', quiet=0.2, max_total=0.5)
            if r and r[0] == 0x00E9:
                cmd, payload, raw = r
                rsz = struct.unpack_from('<I', payload, 0)[0]
                log("E5 SUCCESS: reported size=%d, data[:32]=%s" % (rsz, payload[4:36].hex()))
            elif r and r[0] is not None:
                log("E5 returned cmd=%#x (not 0xE9)" % r[0])
        except Exception as e:
            log("E5 exception: %s" % e)
    log("=== E5 probe done ===")
    return 0

if __name__ == '__main__':
    sys.exit(main())
