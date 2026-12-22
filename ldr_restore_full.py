#!/usr/bin/env python3 -u
"""One-shot: 0001 BootROM -> upload LDRAppend -> JUMP -> SET_CONFIG(0)
-> USBDEVFS_RESET (port reset equivalent) -> catch 0fca:8001 RAMLoader
-> Barry handshake -> RIM-RAMLoader select -> 0xF3 probe.

Key difference vs bb_ramload.py: does the device-level USBDEVFS_RESET at the
point where Windows does the hub PORT_RESET (pcap frame 10107 at 115.430,
~1.87 s after SET_CONFIG(0)).  That makes LDR run and the device
re-enumerate as 0fca:8001 RAMLoader (pcap frame 10132).
"""
import os, sys, time, struct, fcntl, ctypes, binascii
sys.path.insert(0, '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
import usb.core, usb.util
import bb_ramload as R

def _bl_build_fixed(seq, region, data=b''):
    """Windows-compatible BootLoader block: total includes crc+total+seq+reg+data."""
    rb = bytes([(region >> 16) & 0xFF, (region >> 8) & 0xFF, region & 0xFF])
    total = 4 + 4 + 1 + 3 + len(data)
    pl = struct.pack('<I', total) + bytes([seq]) + rb + data
    crc = binascii.crc32(pl) & 0xFFFFFFFF
    return struct.pack('<I', crc) + pl
R.BBRam.bl_build = staticmethod(_bl_build_fixed)

def _auto_seq_nop(self, r):
    """Windows never sends 0x13 packets — just skip them, do not reply."""
    return bool(r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13)
R.BBRam.auto_seq_ack = _auto_seq_nop

USBDEVFS_RESET = 0x5514

def log(m):
    R.log(m)

def usbfs_path(dev):
    return "/dev/bus/usb/%03d/%03d" % (dev.bus, dev.address)

def dev_reset(dev):
    p = usbfs_path(dev)
    try:
        fd = os.open(p, os.O_RDWR)
    except Exception as e:
        return "open %s: %s" % (p, e)
    try:
        fcntl.ioctl(fd, USBDEVFS_RESET, 0)
        return "ok"
    except Exception as e:
        return str(e)
    finally:
        try: os.close(fd)
        except: pass

def wait_any_rim(timeout=20.0):
    """Wait for the device to disappear then re-enumerate; return (dev,pid)."""
    t0 = time.time()
    while time.time() - t0 < 5.0:
        if usb.core.find(idVendor=0x0fca) is None:
            break
        time.sleep(0.05)
    t0 = time.time()
    while time.time() - t0 < timeout:
        d = usb.core.find(idVendor=0x0fca)
        if d is not None:
            return d, d.idProduct
        time.sleep(0.02)
    return None, 0

def main():
    # ---- 1. wait for BootROM 0001 ----
    bb = R.BBRam()
    if os.environ.get('BB_DIRECT'):
        log("BB_DIRECT: skipping all wait, connecting to 0001 immediately ...")
    elif not os.environ.get('BB_NOWAIT'):
        log("waiting for 0fca:0001 (fresh boot: must see device disappear first) ...")
        t0 = time.time()
        while time.time() - t0 < 600:
            if usb.core.find(idVendor=0x0fca) is None:
                break
            time.sleep(0.2)
        log("device gone (or 10 min) — now waiting for fresh 0fca:0001 ...")
    else:
        log("BB_NOWAIT: skipping disappear wait, finding 0001 ...")
    for _attempt in range(60):
        bb.dev = bb.find(0x0001, timeout=28800)
        if not bb.dev:
            log("ERROR: no 0fca:0001"); return 1
        log("found 0001 at bus %d addr %d" % (bb.dev.bus, bb.dev.address))
        try:
            bb.claim()
            break
        except Exception as e:
            log("claim failed (%s), retrying ..." % e)
            time.sleep(0.3)
            bb.dev = None
    else:
        log("ERROR: could not claim 0001 after 60 attempts"); return 1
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
    bb.bl_handshake()
    bb.bl_flash_info()
    # upload LDRAppend_full.bin (180784 = 180736 + 48-byte tail at 0x4002c200, per pcap)
    def _upload_exact(bbx, ldr_path, base=0x40000000, chunk=256):
        blob = open(ldr_path, 'rb').read()
        total = len(blob)
        log("  upload %s: %d bytes" % (ldr_path, total))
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
        ok, _, _, resp, _ = bbx.bl_cmd(seq, 0x0205F0, struct.pack('<I', base))
        log("  JUMP reply region=0x%06x" % resp)
        return True
    if not _upload_exact(bb, 'LDRAppend_full.bin'):
        log("ERROR: LDR upload failed"); return 1
    log("LDR upload + JUMP done")

    # ---- 2. post-JUMP: device sends 0x13 then CLOSE_SOCKET (0x0b); host replies 0x0c ----
    # pcap 10066 (0x13, IN), 10068 (0x0b, IN), 10069 (0x0c, OUT), then 0.4s gap, SET_CONFIG(0).
    t_end = time.time() + 0.35
    got_close = False
    while time.time() < t_end:
        r = bb.rx(500)
        if r is None:
            continue
        if len(r) >= 5 and r[0] == 0 and r[1] == 0:
            cmd = r[4]
            if cmd == 0x0b:
                ch = r[5] if len(r) > 5 else bb.ch
                fl = r[6] if len(r) > 6 else 0
                sq = r[7] if len(r) > 7 else 0
                try:
                    bb.tx(struct.pack('<BBHBBBB', 0, 0, 8, 0x0c, ch, fl, sq))
                    log("device CLOSE_SOCKET -> replied CLOSED_SOCKET (ch=%d fl=%d sq=%d)" % (ch, fl, sq))
                except Exception as e:
                    log("CLOSED_SOCKET reply failed (device switched): %s" % e)
                got_close = True
                break
            elif cmd == 0x13:
                log("device 0x13 seq packet: %s (ignored, like pcap)" % r.hex())
                continue
            else:
                log("post-jump pkt cmd=0x%02x: %s" % (cmd, r.hex()))
    log("got_close=%s" % got_close)
    if got_close:
        log("device sent CLOSE_SOCKET -> waiting for 0fca:8001 re-enumeration ...")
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
            log("SET_CONFIG(0) ok")
        except Exception as e:
            log("SET_CONFIG(0) -> %s" % e)
        time.sleep(1.85)
        log("USBDEVFS_RESET -> %s" % dev_reset(bb.dev))
        t0 = time.time()
        dev, pid = wait_any_rim(20.0)
        log("after reset: dev=%s pid=0x%04x (%.2fs)" % (dev, pid, time.time()-t0))

    # ---- 4. 8001 RAMLoader: sock-2 protocol ----
    if dev is None or pid != 0x8001:
        log("unexpected state (dev=%s pid=0x%04x)" % (dev, pid)); return 1
    log("=== 0fca:8001 RAMLoader present: handshake + select + sock-2 probe ===")
    try: usb.util.dispose_resources(dev)
    except Exception: pass
    bb.dev = usb.core.find(idVendor=0x0fca, idProduct=0x8001)
    try: bb.claim()
    except Exception as e: log("claim: %s" % e)
    bb.seq = 0
    bb.handshake(include_extprop=False)
    log("handshake done")
    ch = bb.select_mode(b'RIM-RAMLoader\x00\x00\x00\x00\x01')
    log("select RIM-RAMLoader -> %s" % ch)
    if ch is None: return 1
    bb.ch = ch
    log("open_socket: %s" % bb.open_socket(ch))
    if os.environ.get('DC_NO_PRE'):
        for _ in range(5):
            r = bb.rx(200)
            if r is None: break
            log("drain: %s" % r[:60].hex())
        def rl_pkt0(sock, cmd, params=b''):
            body = struct.pack('<HH', 8 + len(params), cmd) + params
            crc = binascii.crc32(body) & 0xffffffff
            return struct.pack('<HH', sock, 12 + len(params)) + body + struct.pack('<I', crc)
        if os.environ.get('DC_LIST'):
            for item in os.environ['DC_LIST'].split(','):
                parts = item.split(':')
                sec = int(parts[0], 0); cnt = int(parts[1], 0) if len(parts) > 1 else 1; aux = int(parts[2], 0) if len(parts) > 2 else 0
                params = struct.pack('<III', sec, cnt, aux)
                pkt = rl_pkt(ch, 0x00DC, params)
                log("dclist: sending DC(0x%X,%d,0x%X) pkt=%s" % (sec, cnt, aux, pkt.hex()))
                try:
                    bb.tx(pkt)
                    end = time.time() + 10.0; r = None
                    while time.time() < end:
                        x = bb.rx(400)
                        if x is None: continue
                        if len(x) >= 8 and x[0] == 0 and x[1] == 0 and x[4] == 0x13:
                            log("seq: %s" % x.hex()); continue
                        r = x; break
                except Exception as e:
                    log("dclist: DC(0x%X) exception: %s" % (sec, e)); r = None
                    with open('/tmp/opencode/dc_list_replies.log', 'a') as fh:
                        fh.write("sector=0x%X count=%d aux=0x%X reply=TX_TIMEOUT\n" % (sec, cnt, aux))
                    break
                log("dclist: DC(0x%X,%d,0x%X) reply: %s" % (sec, cnt, aux, r[:80].hex() if r else None))
                with open('/tmp/opencode/dc_list_replies.log', 'a') as fh:
                    fh.write("sector=0x%X count=%d aux=0x%X reply=%s\n" % (sec, cnt, aux, r.hex() if r else "None"))
                time.sleep(2.0)
            log("=== PROBE DCLIST done ===")
            return 0
        sec = int(os.environ.get('DC_SECTOR', '0x179'), 0)
        aux = int(os.environ.get('DC_AUX', '0'), 0)
        cnt = int(os.environ.get('DC_COUNT', '1'), 0)
        params = struct.pack('<III', sec, cnt, aux)
        pkt = rl_pkt0(ch, 0x00DC, params)
        log("no-pre: sending DC(sector=0x%X, count=%d, aux=0x%X) pkt=%s" % (sec, cnt, aux, pkt.hex()))
        try:
            bb.tx(pkt)
            end = time.time() + 10.0; r = None
            while time.time() < end:
                x = bb.rx(400)
                if x is None: continue
                if len(x) >= 8 and x[0] == 0 and x[1] == 0 and x[4] == 0x13:
                    log("seq: %s" % x.hex()); continue
                r = x; break
        except Exception as e:
            log("no-pre: DC tx/rx exception: %s" % e); r = None
        log("no-pre: DC(0x%X,%d,0x%X) reply: %s" % (sec, cnt, aux, r[:80].hex() if r else None))
        if r:
            with open('/tmp/opencode/dc_reply_nopre.log', 'w') as fh:
                fh.write("sector=0x%X count=%d aux=0x%X reply=%s\n" % (sec, cnt, aux, r.hex()))
        log("=== PROBE NO-PRE DC done ===")
        return 0
    if os.environ.get('PROBE_F3DC'):
        for _ in range(5):
            r = bb.rx(200)
            if r is None: break
            log("drain: %s" % (r[:60].hex()))
        def rl_pkt(sock, cmd, params=b''):
            body = struct.pack('<HH', 8 + len(params), cmd) + params
            crc = binascii.crc32(body) & 0xffffffff
            return struct.pack('<HH', sock, 12 + len(params)) + body + struct.pack('<I', crc)
        def send_wait(ch2, cmd, params=b'', tmo=3.0):
            bb.tx(rl_pkt(ch2, cmd, params))
            end = time.time() + tmo
            while time.time() < end:
                r = bb.rx(400)
                if r is None: continue
                if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13: continue
                return r
            return None
        # baseline: in-range sector from pcap (0x200), then AMSS sector 0x6B
        for sec in (0x200, 0x6B):
            params = struct.pack('<III', sec, 1, 0)
            log("sending DC(sector=0x%X, count=1, seed=0) pkt=%s" % (sec, rl_pkt(ch, 0x00DC, params).hex()))
            r = send_wait(ch, 0x00DC, params, 10.0)
            log("DC(0x%X,1,0) reply: %s" % (sec, r[:80].hex() if r else None))
            if r is None and sec == 0x200:
                break
        log("=== PROBE DC done ===")
        return 0
    for _ in range(5):
        r = bb.rx(200)
        if r is None: break
        log("drain: %s" % r[:60].hex())
    def rl_pkt(sock, cmd, params=b''):
        body = struct.pack('<HH', 8 + len(params), cmd) + params
        crc = binascii.crc32(body) & 0xffffffff
        return struct.pack('<HH', sock, 12 + len(params)) + body + struct.pack('<I', crc)
    # replay pcap sock-2 preamble (OUT frames < 10548, before first 0xEE)
    def read_full(tmo=8.0):
        end = time.time() + tmo
        buf = b""; size = None
        while time.time() < end:
            r = bb.rx(500)
            if r is None: continue
            if size is None:
                if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
                    log("    seq: %s" % r.hex()); continue
                if len(r) < 4: continue
                size = struct.unpack_from("<H", r, 2)[0]
                buf = r
            else:
                buf += r
            if len(buf) >= size:
                return buf
        return None

    pre = []
    for line in open('/tmp/opencode/ram_out.txt'):
        parts = line.split('\t')
        if len(parts) != 2: continue
        fn = int(parts[0])
        if fn >= 10548: continue
        b = bytes.fromhex(parts[1].strip())
        if len(b) >= 8 and struct.unpack_from('<H', b, 0)[0] == 2:
            pre.append((fn, b))
    log("preamble packets: %d" % len(pre))
    for fn, b in pre:
        cmd = struct.unpack_from('<H', b, 6)[0]
        try: bb.tx(b)
        except Exception as e:
            log("frame %d cmd 0x%04x tx err: %s" % (fn, cmd, e)); break
        got = read_full(8.0)
        if got is None:
            log("frame %d cmd 0x%04x -> NO REPLY" % (fn, cmd)); break
        log("frame %d cmd 0x%04x -> len=%d %s" % (fn, cmd, len(got), got[:48].hex()))
        if cmd in (0xd9, 0xf2, 0xdc, 0xce, 0xcc):
            with open('/tmp/opencode/full_replies.log', 'a') as fh:
                fh.write("frame %d cmd 0x%04x len=%d %s\n" % (fn, cmd, len(got), got.hex()))
        while True:
            r = bb.rx(150)
            if r is None: break
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
                log("    seq: %s" % r.hex()); continue
            log("    extra: len=%d %s" % (len(r), r[:32].hex()))
    if os.environ.get('PROBE_D9'):
        def drain_d9(quiet=0.5, max_total=3.0):
            t0 = time.time(); last = time.time()
            while time.time() - t0 < max_total and time.time() - last < quiet:
                r = bb.rx(150)
                if r is None: continue
                last = time.time()
                log("drain_d9: len=%d %s" % (len(r), r[:40].hex()))
        drain_d9()
        d9 = None
        for line in open('/tmp/opencode/ram_out.txt'):
            parts = line.split('\t')
            if len(parts) == 2 and int(parts[0]) == 10476:
                d9 = bytes.fromhex(parts[1].strip())
        log("PROBE_D9: sending D9 frame %s" % d9.hex())
        try:
            bb.tx(d9)
            got = read_full(8.0)
        except Exception as e:
            log("PROBE_D9 tx/rx exception: %s" % e); got = None
        if got:
            log("PROBE_D9 reply len=%d %s" % (len(got), got.hex()))
            with open('/tmp/opencode/d9_reply.log', 'w') as fh:
                fh.write("len=%d %s\n" % (len(got), got.hex()))
        else:
            log("PROBE_D9 reply: None")
        log("=== PROBE D9 done ===")
        return 0
    if os.environ.get('PROBE_AFTER_PRE') or os.environ.get('RESTORE_FULL') or os.environ.get('RESTORE_GROUPS'):
        for _ in range(5):
            r = bb.rx(200)
            if r is None: break
            log("drain2: %s" % r[:60].hex())
        def send_wait2(ch2, cmd, params=b'', tmo=10.0):
            bb.tx(rl_pkt(ch2, cmd, params))
            end = time.time() + tmo
            while time.time() < end:
                r = bb.rx(400)
                if r is None: continue
                if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
                    log("seq: %s" % r.hex()); continue
                return r
            return None
        # extended replay: F2 frames 11006 (sel=0) and 11078 (sel=1) from pcap
        f2s = {}
        for line in open('/tmp/opencode/ram_out.txt'):
            parts = line.split('\t')
            if len(parts) != 2: continue
            fn = int(parts[0])
            if fn in (11006, 11078):
                f2s[fn] = bytes.fromhex(parts[1].strip())
        def drain_all(tag, quiet=0.5, max_total=4.0):
            t0 = time.time(); last = time.time(); n = 0
            while time.time() - t0 < max_total and time.time() - last < quiet:
                r = bb.rx(150)
                if r is None: continue
                last = time.time(); n += 1
                log("drain[%s]: len=%d %s" % (tag, len(r), r[:40].hex()))
            log("drain[%s]: %d packets" % (tag, n))
        drain_all("pre-f2", quiet=0.8, max_total=3.0)
        for fn in (11006, 11078):
            b = f2s[fn]
            try:
                bb.tx(b)
            except Exception as e:
                log("F2 frame %d tx exception: %s" % (fn, e)); break
            got = read_full(8.0)
            log("F2 frame %d cmd 0x%04x tx -> reply: %s" % (fn, struct.unpack_from('<H', b, 6)[0], got[:48].hex() if got else None))
            drain_all("post-f2-%d" % fn, quiet=0.3, max_total=1.0)
        if os.environ.get('RESTORE_GROUPS'):
            BLK = 0x10000
            log("RESTORE_GROUPS branch")
            specs = []
            for gp in os.environ['RESTORE_GROUPS'].split(','):
                path_s, start_s = gp.rsplit(':', 1)
                specs.append((path_s, int(start_s, 0)))
            def wait_cmd(want, tmo=5.0):
                end = time.time() + tmo
                while time.time() < end:
                    r = bb.rx(100)
                    if r is None: continue
                    if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
                        continue
                    if len(r) >= 8:
                        c = struct.unpack_from('<H', r, 6)[0]
                        if c != want:
                            log("wait_cmd want %#x got %#x len=%d %s" % (want, c, len(r), r[:32].hex()))
                        return r
                return None
            all_ok = True
            for gp, start in specs:
                data = open(gp, 'rb').read()
                log("RESTORE group %s start=%#x len=%d" % (gp, start, len(data)))
                if len(data) != 8 * BLK:
                    log("bad group size"); all_ok = False; break
                ok = True
                for bi in range(8):
                    block = start + bi
                    blk = data[bi*BLK:(bi+1)*BLK]
                    params = struct.pack('<II', block, BLK) + b'\x00'*20 + struct.pack('<II', 2, 1)
                    bb.tx(rl_pkt(ch, 0x00EE, params)); got = wait_cmd(0x00DE)
                    if got is None or struct.unpack_from('<H', got, 6)[0] != 0x00DE:
                        log("EE fail blk %#x got %s" % (block, got.hex() if got else None)); ok = False; break
                    for idx, (o, ln) in enumerate([(0,16364),(16364,16364),(32728,16364),(49092,16364),(65456,80)]):
                        params = struct.pack('<I', block) + b'\x00'*4 + blk[o:o+ln]
                        bb.tx(rl_pkt(ch, 0x00FD, params)); got = wait_cmd(0x00DF)
                        if got is None or struct.unpack_from('<H', got, 6)[0] != 0x00DF:
                            log("FD fail blk %#x idx %d got %s" % (block, idx, got.hex() if got else None)); ok = False; break
                    if not ok: break
                if not ok: all_ok = False; break
                bb.tx(rl_pkt(ch, 0x40C0, b'')); got = wait_cmd(0x00C0, 10.0)
                log("C0 group start=%#x got %s" % (start, got[:32].hex() if got else None))
            if all_ok:
                post = [(0x179, 0xc6026369), (0x191, 0x5222948d), (0x193, 0x4c380092)]
                for sec, want in post:
                    bb.tx(rl_pkt(ch, 0x00DC, struct.pack('<III', sec, 1, 0)))
                    got2 = wait_cmd(0x00CC, 10.0)
                    crc2 = struct.unpack_from('<I', got2, 8)[0] if got2 and len(got2) >= 12 else None
                    log("POST_DC %#x got %s want %08x %s" % (sec, ("%08x" % crc2) if crc2 is not None else str(crc2), want, "OK" if crc2 == want else "MISMATCH"))
            log("RESTORE sending EF")
            try:
                bb.tx(rl_pkt(ch, 0x80EF, b'')); got = wait_cmd(0x00EF, 2.0)
                log("RESTORE EF reply %s" % (got.hex() if got else None))
            except Exception as e:
                log("RESTORE EF exception: %s" % e)
            log("=== RESTORE_GROUPS done all_ok=%s ===" % all_ok)
            return 0
        if os.environ.get('RESTORE_FULL'):
            import zlib
            BLK = 0x10000
            cp = open('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/chevka_extract/chevka_payload.bin','rb').read()
            K = 0xd7978eeb
            start = int(os.environ.get('RESTORE_START', '0x179'), 0)
            count = int(os.environ.get('RESTORE_COUNT', str(0x48B - 0x179 + 1)), 0)
            log("RESTORE_FULL blocks %#x..%#x count=%d" % (start, start+count-1, count))
            exp_crc = {}
            for b in range(start, start+count):
                o = 0xC + (b - 0x179) * BLK
                exp_crc[b] = (zlib.crc32(cp[o:o+BLK]) & 0xffffffff) ^ K
            def wait_cmd(want, tmo=5.0):
                end = time.time() + tmo
                while time.time() < end:
                    r = bb.rx(100)
                    if r is None: continue
                    if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
                        continue
                    if len(r) >= 8:
                        c = struct.unpack_from('<H', r, 6)[0]
                        if c != want:
                            log("wait_cmd want %#x got %#x len=%d %s" % (want, c, len(r), r[:32].hex()))
                        return r
                return None
            def drain_after(tag):
                for _ in range(4):
                    r = bb.rx(15)
                    if r is None: break
                    if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
                        continue
                    log("drain_after[%s] len=%d %s" % (tag, len(r), r[:32].hex()))
            ok = True
            t0 = time.time()
            for i, block in enumerate(range(start, start + count)):
                o = 0xC + (block - 0x179) * BLK
                blk = cp[o:o+BLK]
                params = struct.pack('<II', block, BLK) + b'\x00'*20 + struct.pack('<II', 2, 1)
                bb.tx(rl_pkt(ch, 0x00EE, params)); got = wait_cmd(0x00DE)
                if got is None or struct.unpack_from('<H', got, 6)[0] != 0x00DE:
                    log("EE fail blk %#x got %s" % (block, got.hex() if got else None)); ok = False; break
                drain_after('ee')
                for idx, (oo, ln) in enumerate([(0,16364),(16364,16364),(32728,16364),(49092,16364),(65456,80)]):
                    params = struct.pack('<I', block) + b'\x00'*4 + blk[oo:oo+ln]
                    bb.tx(rl_pkt(ch, 0x00FD, params)); got = wait_cmd(0x00DF)
                    if got is None or struct.unpack_from('<H', got, 6)[0] != 0x00DF:
                        log("FD fail blk %#x idx %d got %s" % (block, idx, got.hex() if got else None)); ok = False; break
                    drain_after('fd')
                if not ok: break
                if (i + 1) % 8 == 0 or i == count - 1:
                    bb.tx(rl_pkt(ch, 0x40C0, b'')); got = wait_cmd(0x4006, 10.0)
                    if got is None:
                        log("C0 no reply at blk %#x" % block); ok = False; break
                    drain_after('c0')
                if (i + 1) % 32 == 0 or i == count - 1:
                    log("RESTORE progress %d/%d blk=%#x elapsed=%.0fs" % (i+1, count, block, time.time()-t0))
            if ok:
                vstart = int(os.environ.get('VERIFY_START', str(start)), 0)
                vcount = int(os.environ.get('VERIFY_COUNT', str(count)), 0)
                log("RESTORE write done, verifying DC CRCs %#x..%#x (%d blocks) ..." % (vstart, vstart+vcount-1, vcount))
                mism = 0
                for i, block in enumerate(range(vstart, vstart + vcount)):
                    bb.tx(rl_pkt(ch, 0x00DC, struct.pack('<III', block, 1, 0)))
                    got = wait_cmd(0x00CC, 5.0)
                    crc = struct.unpack_from('<I', got, 8)[0] if got and len(got) >= 12 else None
                    oo = 0xC + (block - 0x179) * BLK
                    want = (zlib.crc32(cp[oo:oo+BLK]) & 0xffffffff) ^ K
                    if crc != want:
                        mism += 1
                        log("DC MISMATCH blk %#x got %s want %08x" % (block, ("%08x" % crc) if crc is not None else str(crc), want))
                    if (i + 1) % 128 == 0:
                        log("RESTORE verify %d/%d mism=%d" % (i+1, vcount, mism))
                log("RESTORE verify complete mism=%d" % mism)
                ok = (mism == 0)
            log("RESTORE sending EF")
            try:
                bb.tx(rl_pkt(ch, 0x80EF, b'')); got = wait_cmd(0x00EF, 2.0)
                log("RESTORE EF reply %s" % (got.hex() if got else None))
            except Exception as e:
                log("RESTORE EF exception: %s" % e)
            log("=== RESTORE_FULL done ok=%s ===" % ok)
            return 0
        if os.environ.get('FLASH_SFI'):
            sfi_path = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/firmware/UMTS/rim0x07001204.sfi'
            sfi = bytearray(open(sfi_path, 'rb').read())
            BLK = 0x10000
            SFI_HDR = 0x14
            g3_off = SFI_HDR + (0x191 - 0x179) * BLK
            struct.pack_into('<HH', sfi, 0x2B4, 0, 0)
            sfi[g3_off+0x2DCB4:g3_off+0x2DCB4+8] = bytes.fromhex('0100a0e31eff2fe1')
            sfi[g3_off+0x2CCF4:g3_off+0x2CCF4+8] = bytes.fromhex('0100a0e31eff2fe1')
            sfi[g3_off+0x0D878:g3_off+0x0D878+8] = bytes.fromhex('0000a0e31eff2fe1')
            sfi_data = sfi[SFI_HDR:]
            n_full = len(sfi_data) // BLK
            remainder = len(sfi_data) % BLK
            n_blocks = n_full + (1 if remainder else 0)
            if remainder:
                sfi_data += b'\xff' * (BLK - remainder)
            log("FLASH_SFI: %d blocks (%d full + %d bytes remainder), patches applied" % (n_blocks, n_full, remainder))
            c1, c2 = struct.unpack_from('<HH', sfi, 0x2B4)
            log("FLASH_SFI: verify counts zeroed: %d,%d" % (c1, c2))
            drain_all("pre-sfi", quiet=0.3, max_total=1.0)
            ok = True
            t_start = time.time()
            for bi in range(n_blocks):
                block = 0x179 + bi
                blk = sfi_data[bi*BLK:(bi+1)*BLK]
                params = struct.pack('<II', block, BLK) + b'\x00'*20 + struct.pack('<II', 2, 1)
                ee = rl_pkt(ch, 0x00EE, params)
                bb.tx(ee); got = read_full(5.0)
                if got is None or len(got) < 8 or struct.unpack_from('<H', got, 6)[0] != 0x00DE:
                    log("FLASH_SFI: block 0x%x EE not DE -- abort (got %s)" % (block, got.hex() if got else None)); ok = False; break
                drain_all("sfi-ee", quiet=0.08, max_total=0.3)
                offs = [(0, 16364), (16364, 16364), (32728, 16364), (49092, 16364), (65456, 80)]
                for idx, (o, ln) in enumerate(offs):
                    params = struct.pack('<I', block) + b'\x00'*4 + blk[o:o+ln]
                    frame = rl_pkt(ch, 0x00FD, params)
                    bb.tx(frame); got = read_full(5.0)
                    if got is None:
                        log("FLASH_SFI: block 0x%x FD %d NO REPLY -- abort" % (block, idx+1)); ok = False; break
                    drain_all("sfi-fd", quiet=0.06, max_total=0.2)
                if not ok: break
                if bi % 50 == 0 or bi == n_blocks - 1:
                    elapsed = time.time() - t_start
                    rate = (bi+1) / elapsed if elapsed > 0 else 0
                    eta = (n_blocks - bi - 1) / rate if rate > 0 else 0
                    log("FLASH_SFI: %d/%d blocks (%.0fs elapsed, ~%.0fs left)" % (bi+1, n_blocks, elapsed, eta))
            if ok:
                c0 = rl_pkt(ch, 0x40C0, b'')
                log("FLASH_SFI: sending C0")
                bb.tx(c0); got = read_full(10.0)
                log("FLASH_SFI: C0 reply %s" % (got.hex() if got else None))
                drain_all("sfi-c0", quiet=0.3, max_total=1.0)
                if not os.environ.get('BB_NOWAIT'):
                    ef = rl_pkt(ch, 0x80EF, b'')
                    log("FLASH_SFI: sending EF")
                    try:
                        bb.tx(ef); got = read_full(5.0)
                        log("FLASH_SFI: EF reply %s" % (got.hex() if got else None))
                    except Exception as e:
                        log("FLASH_SFI: EF exception: %s" % e)
            log("=== FLASH_SFI done ok=%s (%.0fs) ===" % (ok, time.time() - t_start))
            return 0
        if os.environ.get('RESTORE8'):
            sfi_path = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/firmware/UMTS/rim0x07001204.sfi'
            sfi = open(sfi_path, 'rb').read()
            BLK = 0x10000
            drain_all("pre-r8", quiet=0.3, max_total=1.0)
            ok = True
            for bi in range(8):
                block = 0x179 + bi
                sfi_start = 0x14 + bi * BLK
                blk = sfi[sfi_start:sfi_start + BLK]
                if len(blk) < BLK:
                    log("RESTORE8: short block data"); ok = False; break
                if bi == 0:
                    ee = bytes.fromhex("020030002c00ee00790100000000010000000000b54dac00c0bf2b01040100000415d9000200000001000000b6048ac3")
                else:
                    params = struct.pack('<II', block, 0x10000) + b'\x00' * 20 + struct.pack('<II', 3, 1)
                    ee = rl_pkt(ch, 0x00EE, params)
                log("RESTORE8: block 0x%x EE %s" % (block, ee.hex()[:80]))
                bb.tx(ee)
                got = read_full(5.0)
                log("RESTORE8: block 0x%x EE reply %s" % (block, got.hex() if got else None))
                if got is None: ok = False; break
                drain_all("r8-ee", quiet=0.1, max_total=0.3)
                offs = [(0, 16364), (16364, 16364), (32728, 16364), (49092, 16364), (65456, 80)]
                for idx, (o, ln) in enumerate(offs):
                    params = struct.pack('<I', block) + b'\x00' * 4 + blk[o:o+ln]
                    frame = rl_pkt(ch, 0x00FD, params)
                    bb.tx(frame)
                    got = read_full(5.0)
                    if got is None:
                        log("RESTORE8: block 0x%x FD %d NO REPLY" % (block, idx+1)); ok = False; break
                    drain_all("r8-fd", quiet=0.08, max_total=0.25)
                log("RESTORE8: block 0x%x done (5 FD)" % block)
                if not ok: break
            if ok:
                c0 = rl_pkt(ch, 0x40C0, b'')
                log("RESTORE8: sending C0 %s" % c0.hex())
                bb.tx(c0)
                got = read_full(10.0)
                log("RESTORE8: C0 reply %s" % (got.hex() if got else None))
                drain_all("r8-c0", quiet=0.3, max_total=1.0)
                ef = rl_pkt(ch, 0x80EF, b'')
                log("RESTORE8: sending EF %s" % ef.hex())
                try:
                    bb.tx(ef)
                    got = read_full(5.0)
                    log("RESTORE8: EF reply %s" % (got.hex() if got else None))
                except Exception as e:
                    log("RESTORE8: EF exception: %s" % e)
            log("=== RESTORE8 done ok=%s ===" % ok)
            return 0
        if os.environ.get('FLIP_TEST'):
            sfi_path = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/firmware/UMTS/rim0x07001204.sfi'
            sfi = open(sfi_path, 'rb').read()
            BLK = 0x10000
            start_sfi = 0x14 + (0x179 - 0x179) * BLK
            blk = bytearray(sfi[start_sfi:start_sfi + BLK])
            flip_off = int(os.environ.get('FLIP_OFFSET', '0x2A8'), 0) - 0x14
            orig = blk[flip_off]
            if os.environ.get('NOFLIP'):
                log("FLIP_TEST: NOFLIP=1 -> writing STOCK block 0x179 (restore)")
            else:
                blk[flip_off] = orig ^ 1 if os.environ.get('FLIP_XOR', '1') == '1' else (0x36 if orig == 0x35 else orig ^ 1)
            log("FLIP_TEST: block 0x179 from SFI 0x%x..0x%x; flipping block offset 0x%x (SFI 0x%x): 0x%02x -> 0x%02x" % (
                start_sfi, start_sfi+BLK, flip_off, start_sfi+flip_off, orig, blk[flip_off]))
            drain_all("pre-flip", quiet=0.3, max_total=1.0)
            # EE special frame for block 0x179 (pcap frame 11156)
            ee = bytes.fromhex("020030002c00ee00790100000000010000000000b54dac00c0bf2b01040100000415d9000200000001000000b6048ac3")
            log("FLIP_TEST: sending EE %s" % ee.hex())
            bb.tx(ee)
            got = read_full(5.0)
            log("FLIP_TEST: EE reply %s" % (got.hex() if got else None))
            drain_all("post-ee", quiet=0.2, max_total=0.5)
            # 5 FD frames: 4 x 16364 + 80
            offs = [(0, 16364), (16364, 16364), (32728, 16364), (49092, 16364), (65456, 80)]
            ok = True
            for idx, (o, ln) in enumerate(offs):
                params = struct.pack('<I', 0x179) + b'\x00' * 4 + bytes(blk[o:o+ln])
                frame = rl_pkt(ch, 0x00FD, params)
                log("FLIP_TEST: FD %d/%d off=%d len=%d frame_len=%d" % (idx+1, len(offs), o, ln, len(frame)))
                try:
                    bb.tx(frame)
                    got = read_full(5.0)
                except Exception as e:
                    log("FLIP_TEST: FD %d exception: %s" % (idx+1, e)); got = None
                log("FLIP_TEST: FD %d reply %s" % (idx+1, got.hex() if got else None))
                if got is None: ok = False; break
                drain_all("post-fd%d" % (idx+1), quiet=0.15, max_total=0.4)
            if ok:
                c0 = rl_pkt(ch, 0x40C0, b'')
                log("FLIP_TEST: sending C0 %s" % c0.hex())
                bb.tx(c0)
                got = read_full(10.0)
                log("FLIP_TEST: C0 reply %s" % (got.hex() if got else None))
                drain_all("post-c0", quiet=0.3, max_total=1.0)
                ef = rl_pkt(ch, 0x80EF, b'')
                log("FLIP_TEST: sending EF %s" % ef.hex())
                try:
                    bb.tx(ef)
                    got = read_full(5.0)
                    log("FLIP_TEST: EF reply %s" % (got.hex() if got else None))
                except Exception as e:
                    log("FLIP_TEST: EF exception: %s" % e)
            log("=== FLIP_TEST done ===")
            return 0
        if os.environ.get('SEND_F6'):
            drain_all("pre-f6", quiet=0.3, max_total=1.0)
            f6 = rl_pkt(ch, 0x00F6, b'')
            log("F6: sending frame %s" % f6.hex())
            try:
                bb.tx(f6)
                got = read_full(8.0)
            except Exception as e:
                log("F6 tx/rx exception: %s" % e); got = None
            if got:
                log("F6 reply len=%d %s" % (len(got), got.hex()))
                with open('/tmp/opencode/f6_reply.log', 'w') as fh:
                    fh.write("len=%d %s\n" % (len(got), got.hex()))
            else:
                log("F6 reply: None")
            drain_all("post-f6", quiet=0.3, max_total=1.0)
        if os.environ.get('D9_AFTER_F2'):
            d9 = None
            for line in open('/tmp/opencode/ram_out.txt'):
                parts = line.split('\t')
                if len(parts) == 2 and int(parts[0]) == 10476:
                    d9 = bytes.fromhex(parts[1].strip())
            drain_all("pre-d9", quiet=0.3, max_total=1.0)
            try:
                bb.tx(d9)
                got = read_full(8.0)
            except Exception as e:
                log("D9-after-f2 tx/rx exception: %s" % e); got = None
            if got:
                log("D9-after-f2 reply len=%d %s" % (len(got), got.hex()))
                with open('/tmp/opencode/d9_reply_sameboot.log', 'w') as fh:
                    fh.write("len=%d %s\n" % (len(got), got.hex()))
            else:
                log("D9-after-f2 reply: None")
            drain_all("post-d9", quiet=0.3, max_total=1.0)
        if os.environ.get('F5_SCAN'):
            out = open('/tmp/opencode/f5_scan.log', 'w')
            for idx in range(int(os.environ.get('F5_FROM', '0')), int(os.environ.get('F5_TO', '16'))):
                params = struct.pack('<I', idx)
                pkt = rl_pkt(ch, 0x00F5, params)
                log("f5scan: sending F5(%d) pkt=%s" % (idx, pkt.hex()))
                try:
                    bb.tx(pkt)
                    got = read_full(5.0)
                except Exception as e:
                    log("f5scan: F5(%d) exception: %s" % (idx, e)); got = None
                log("f5scan: F5(%d) reply len=%s hex=%s" % (idx, len(got) if got else None, got.hex() if got else None))
                out.write("idx=%d reply=%s\n" % (idx, got.hex() if got else "None")); out.flush()
                drain_all("post-f5", quiet=0.2, max_total=0.5)
            out.close()
            log("=== PROBE F5SCAN done ===")
            return 0
        if os.environ.get('DC_LIST'):
            for item in os.environ['DC_LIST'].split(','):
                parts = item.split(':')
                sec = int(parts[0], 0); cnt = int(parts[1], 0) if len(parts) > 1 else 1; aux = int(parts[2], 0) if len(parts) > 2 else 0
                params = struct.pack('<III', sec, cnt, aux)
                pkt = rl_pkt(ch, 0x00DC, params)
                log("dclist: sending DC(0x%X,%d,0x%X) pkt=%s" % (sec, cnt, aux, pkt.hex()))
                try:
                    bb.tx(pkt)
                    end = time.time() + 10.0; r = None
                    while time.time() < end:
                        x = bb.rx(400)
                        if x is None: continue
                        if len(x) >= 8 and x[0] == 0 and x[1] == 0 and x[4] == 0x13:
                            log("seq: %s" % x.hex()); continue
                        r = x; break
                except Exception as e:
                    log("dclist: DC(0x%X) exception: %s" % (sec, e)); r = None
                log("dclist: DC(0x%X,%d,0x%X) reply: %s" % (sec, cnt, aux, r[:80].hex() if r else None))
                with open('/tmp/opencode/dc_list_replies.log', 'a') as fh:
                    fh.write("sector=0x%X count=%d aux=0x%X reply=%s\n" % (sec, cnt, aux, r.hex() if r else "None"))
                time.sleep(0.3)
            log("=== PROBE DCLIST done ===")
            return 0
        sec = int(os.environ.get('DC_SECTOR', '0x179'), 0)
        aux = int(os.environ.get('DC_AUX', '0'), 0)
        cnt = int(os.environ.get('DC_COUNT', '1'), 0)
        params = struct.pack('<III', sec, cnt, aux)
        log("after-f2: sending DC(sector=0x%X, count=%d, aux=0x%X) pkt=%s" % (sec, cnt, aux, rl_pkt(ch, 0x00DC, params).hex()))
        try:
            r = send_wait2(ch, 0x00DC, params, 10.0)
        except Exception as e:
            log("after-f2: DC(0x%X) tx/rx exception: %s" % (sec, e)); r = None
        log("after-f2: DC(0x%X,%d,0x%X) reply: %s" % (sec, cnt, aux, r[:80].hex() if r else None))
        if r:
            with open('/tmp/opencode/dc_reply.log', 'w') as fh:
                fh.write("sector=0x%X count=%d aux=0x%X reply=%s\n" % (sec, cnt, aux, r.hex()))
        log("=== PROBE AFTER-PRE done ===")
        return 0
    # continue in the same session with remaining packets (fn >= 10548: EE erase / FD write ...)
    rem = []
    for line in open('/tmp/opencode/ram_out.txt'):
        parts = line.split('\t')
        if len(parts) != 2: continue
        fn = int(parts[0])
        if fn < 10548: continue
        b = bytes.fromhex(parts[1].strip())
        if len(b) >= 8 and struct.unpack_from('<H', b, 0)[0] == 2:
            rem.append((fn, b))
    log("continuing with %d reflash packets (EE/FD ...)" % len(rem))
    n = 0
    for fn, b in rem:
        cmd = struct.unpack_from('<H', b, 6)[0]
        if os.environ.get('ERASE_ONLY') and cmd == 0x00FD:
            continue
        try: bb.tx(b)
        except Exception as e:
            log("frame %d cmd 0x%04x tx err: %s" % (fn, cmd, e)); break
        got = read_full(8.0)
        if got is None:
            log("frame %d cmd 0x%04x -> NO REPLY" % (fn, cmd)); break
        n += 1
        if n <= 8 or n % 50 == 0:
            log("  %d/%d frame %d cmd 0x%04x -> len=%d %s" % (n, len(rem), fn, cmd, len(got), got[:32].hex()))
        while True:
            r = bb.rx(120)
            if r is None: break
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13: continue
            log("    extra: len=%d %s" % (len(r), r[:32].hex()))
    log("=== done: preamble + %d reflash packets ===" % n)

    # --- after 0x80EF the device reboots by itself; catch 8004 and try JavaLoader fast ---
    log("waiting for post-reflash reboot -> 0fca:8004 ...")
    d4 = None; t0 = time.time()
    while time.time() - t0 < 180:
        d4 = usb.core.find(idVendor=0x0fca, idProduct=0x8004)
        if d4 is not None: break
        time.sleep(0.2)
    if d4 is None:
        log("no 8004 after reboot"); return 1
    log("8004 back after reboot — pcap-order handshake + JavaLoader select")
    bb.dev = d4
    try: bb.claim()
    except Exception as e: log("claim: %s" % e)
    bb.seq = 0
    bb.tx(bb.cp(1, 0xFF, pl=os.urandom(8)))
    for _ in range(3):
        r = bb.rx(1000)
        if r and len(r) >= 8 and r[4] == 2: break
    attrs14 = [(1,0x14),(4,8),(5,4),(6,4),(7,4),(8,4),(0xA,4),(0xB,4),(0xC,2),(2,0x7D0),(3,0x7D0),(0xD,8),(0xF,0xF),(0x10,1)]
    for atype, bsize in attrs14:
        bb.tx(bb.cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = bb.rx(800)
            if r is None or (len(r) >= 8 and r[4] == 6): break
    bb.tx(bb.cp(0x1B, 0xFF, pl=struct.pack('<I', 1)))
    for _ in range(3): bb.rx(800)
    bb.tx(bb.cp(5, 0xFF, pl=struct.pack('<HH', 4, 0x11)))
    for _ in range(5):
        r = bb.rx(800)
        if r is None or (len(r) >= 8 and r[4] == 6): break
    ch = bb.select_mode(b'RIM_JavaLoader\x00\x00\x00')
    log("post-reboot select -> %s" % ch)
    if ch is not None:
        bb.ch = ch
        log("open_socket: %s" % bb.open_socket(ch))
        bb.tx(struct.pack('<HHBBH', ch, 8, 0x64, 0, 0))
        for i in range(8):
            r = bb.rx(1200)
            if r is None: continue
            log("hello rx: %s" % r[:40].hex())
            if len(r) >= 8 and r[4] == 0x65: break
        bb.tx(struct.pack('<HHBBH', ch, 8, 0x8D, 0, 0))
        for i in range(8):
            r = bb.rx(3000)
            if r is None: continue
            log("wipe rx: %s" % r[:60].hex())
    log("=== all done ===")
    return 0

if __name__ == '__main__':
    sys.exit(main())
