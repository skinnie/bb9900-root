#!/usr/bin/env python3
"""
BB 9900 RAMLoader-path flasher (3-stage) — replays flash2.pcap state machine.

Stage 1 (0fca:8004): Barry handshake → SELECT_MODE BL (rejected) → RESET → drop
Stage 2 (0fca:0001 ec_agent): Re-handshake (no ExtProp) → SELECT_MODE BL (accepted ch=1)
                              → OPEN_SOCKET → BL handshake 0x06 0x06
                              → read flash info (--probe stops here)
                              → stream LDRAppend.bin → SELECT_MODE RAMLoader (5-byte tail)
Stage 3 (0fca:8001 RAMLoader): Barry handshake → SELECT_MODE RAMLoader → OPEN_SOCKET
                               → 0xF3 GET_INFO probe → 0xDC READ / 0xFD WRITE / 0xEF REBOOT

Modes:
  --probe       : phases 1 → 2a only; stop after BL open + flash info read on 0001. SAFE.
  --upload-ldr  : phases 1 → 2b; stream LDRAppend.bin, mode-switch to RAMLoader on 8001.
  --dump FILE   : phases 1 → 3; dump NAND via 0xDC into FILE. Needs --upload-ldr also.
"""
import struct, time, os, sys, binascii, argparse
try:
    import usb.core, usb.util
except ImportError:
    print("pip install pyusb"); sys.exit(1)

try:
    import libusb_package
    _BACKEND = libusb_package.get_libusb1_backend()
except Exception:
    _BACKEND = None

EP_OUT = 0x02; EP_IN = 0x82
VID = 0x0fca

def log(msg):
    print("[%s] %s" % (time.strftime('%H:%M:%S'), msg)); sys.stdout.flush()


class BBRam:
    def __init__(self):
        self.dev = None
        self.seq = 0
        self.ch = None  # current BL channel

    def claim(self):
        try:
            if self.dev.is_kernel_driver_active(0):
                self.dev.detach_kernel_driver(0)
        except: pass
        try: usb.util.dispose_resources(self.dev)
        except: pass
        usb.util.claim_interface(self.dev, 0)

    def release(self):
        try: usb.util.release_interface(self.dev, 0)
        except: pass

    def find(self, pid, timeout=30):
        t0 = time.time()
        while time.time() - t0 < timeout:
            d = usb.core.find(idVendor=VID, idProduct=pid, backend=_BACKEND)
            if d:
                return d
            time.sleep(0.5)
        return None

    def next_seq(self):
        s = self.seq; self.seq = (s + 1) & 0xFF; return s

    def cp(self, op, ch=0xFF, flags=0, pl=b''):
        return struct.pack('<BBHBBBB', 0, 0, 8 + len(pl), op, ch, flags, self.next_seq()) + pl

    def barry(self, sock, data):
        return struct.pack('<HH', sock, 4 + len(data)) + data

    def tx(self, data):
        self.dev.write(EP_OUT, data, timeout=5000)

    def rx(self, t=5000):
        try: return bytes(self.dev.read(EP_IN, 65536, timeout=t))
        except usb.core.USBTimeoutError: return None
        except usb.core.USBError: return None

    def auto_seq_ack(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            self.tx(self.cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            return True
        return False

    def handshake(self, include_extprop=True):
        # ECHO
        self.tx(self.cp(1, 0xFF, pl=os.urandom(8)))
        for _ in range(3):
            r = self.rx()
            if r and len(r) >= 8 and r[4] == 2: break
        # 15 attrs (same template as flash2.pcap stage 2)
        for atype, bsize in [(1,0x14),(4,8),(5,4),(6,4),(7,4),(8,4),(0xA,4),(0xB,4),
                              (0xC,2),(2,0x7D0),(3,0x7D0),(0xD,8),(0xF,0xF),(0x10,1),(0x11,4)]:
            self.tx(self.cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
            for _ in range(5):
                r = self.rx(2000)
                if r is None or (len(r) >= 8 and r[4] == 6): break
        if include_extprop:
            self.tx(self.cp(0x1B, 0xFF, pl=struct.pack('<I', 1)))
            for _ in range(3): self.rx(2000)

    def select_mode(self, mode_bytes):
        """Send SELECT_MODE. Returns channel on accept, None on reject."""
        self.tx(self.cp(7, 0xFF, pl=mode_bytes))
        for _ in range(15):
            r = self.rx(5000)
            if r is None: return None
            if self.auto_seq_ack(r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0:
                if r[4] == 8:
                    return r[5]
                elif r[4] == 9:
                    return None
        return None

    def open_socket(self, ch):
        self.tx(self.cp(0x0A, ch, pl=struct.pack('<I', 0x00031000)))
        for _ in range(10):
            r = self.rx(5000)
            if r is None: return False
            if self.auto_seq_ack(r): continue
            if len(r) >= 8 and r[4] == 0x10:
                return True
        return False

    # === Stage 1: trigger drop on 8004 ===

    def stage1_trigger_drop(self):
        log("=== Stage 1: 8004 trigger drop ===")
        self.dev = self.find(0x8004, timeout=15)
        if not self.dev:
            log("ERROR: no 0fca:8004"); return False
        self.claim()
        self.handshake(include_extprop=True)
        log("  Barry handshake done")
        ch = self.select_mode(b'RIM-BootLoader\x00\x00\x01')
        if ch is not None:
            log("  WARNING: SELECT_MODE BL accepted on 8004 ch=%d (unusual, pcap says reject)" % ch)
            self.ch = ch
            return "already-open"
        log("  SELECT_MODE BL rejected (expected). Sending RESET (0x03)...")
        self.tx(self.cp(0x03, 0xFF))
        for _ in range(3):
            r = self.rx(3000)
            if r and len(r) >= 8 and r[4] == 0x04:
                log("  RESET_REPLY received"); break
        self.release()
        self.dev = None
        return True

    # === Stage 2: ec_agent 0001 → BL accept ===

    def stage2_open_bl(self):
        log("=== Stage 2: wait for 0fca:0001 ec_agent ===")
        time.sleep(2.5)  # pcap gap: 109.97 → 112.07 ~2.1s
        self.dev = self.find(0x0001, timeout=30)
        if not self.dev:
            log("ERROR: 0fca:0001 did not appear"); return False
        log("  Found 0001")
        wait_env = os.environ.get('BB_WAIT_0001', '1.0')
        wait_s = float(wait_env)
        if wait_s > 1.0:
            log("  Holding on 0001 for %ss (zadig window)..." % wait_s)
            for i in range(int(wait_s)):
                time.sleep(1.0)
                # keep refinding so we notice if device slips away
                d = self.find(0x0001, timeout=1)
                if d is None:
                    log("  WARN: 0001 vanished at t=%ds" % i)
                    break
            self.dev = self.find(0x0001, timeout=5)
            if self.dev is None:
                log("ERROR: 0001 gone"); return False
        else:
            time.sleep(1.0)
        self.claim()
        self.seq = 0
        self.handshake(include_extprop=False)  # no ExtProp on stage 2 per pcap
        log("  Barry handshake done on 0001")
        ch = self.select_mode(b'RIM-BootLoader\x00\x00\x01')
        if ch is None:
            log("ERROR: SELECT_MODE BL rejected on 0001"); return False
        log("  SELECT_MODE BL ACCEPTED ch=%d" % ch)
        self.ch = ch
        if not self.open_socket(ch):
            log("ERROR: OPEN_SOCKET failed"); return False
        log("  OPEN_SOCKET ok")
        for _ in range(3): self.rx(400)
        return True

    # === BootLoader protocol on ch ===

    @staticmethod
    def bl_build(seq, region, data=b''):
        rb = bytes([(region >> 16) & 0xFF, (region >> 8) & 0xFF, region & 0xFF])
        total = 4 + 1 + 3 + len(data)
        pl = struct.pack('<I', total) + struct.pack('B', seq) + rb + data
        crc = binascii.crc32(pl) & 0xFFFFFFFF
        return struct.pack('<I', crc) + pl

    @staticmethod
    def bl_parse(data):
        if len(data) < 12: return False, 0, 0, 0, data
        crc = struct.unpack_from('<I', data, 0)[0]
        rest = data[4:]
        ok = (binascii.crc32(rest) & 0xFFFFFFFF) == crc
        size = struct.unpack_from('<I', rest, 0)[0]
        seq = rest[4]
        region = (rest[5] << 16) | (rest[6] << 8) | rest[7]
        return ok, size, seq, region, rest[8:]

    def drain_seq(self, t=20):
        while True:
            r = self.rx(t)
            if r is None: break
            if self.auto_seq_ack(r): continue
            break

    def bl_read(self, t=5000):
        for _ in range(20):
            r = self.rx(t)
            if r is None: return None
            if self.auto_seq_ack(r): continue
            if len(r) >= 4:
                sk = struct.unpack_from('<H', r, 0)[0]
                if sk == self.ch:
                    return r[4:]
            t = 1000
        return None

    def bl_cmd(self, seq, region, data=b''):
        self.drain_seq()
        pkt = self.bl_build(seq, region, data)
        self.tx(self.barry(self.ch, pkt))
        resp = self.bl_read()
        if resp is None: return False, 0, 0, 0, b''
        return self.bl_parse(resp)

    def bl_handshake(self):
        log("  BL handshake 0x06 0x06")
        self.drain_seq()
        self.tx(self.barry(self.ch, b'\x06\x06'))
        r = self.bl_read()
        if r:
            ok, size, seq, region, pl = self.bl_parse(r)
            log("  HS: crc_ok=%s size=0x%04x seq=%d region=0x%06x" % (ok, size, seq, region))
            return True
        log("  HS: no response"); return False

    def bl_flash_info(self):
        log("  BL read flash info (region 0x0001F0)")
        ok, size, seq, region, pl = self.bl_cmd(0, 0x0001F0)
        log("  INFO: crc_ok=%s region=0x%06x payload=%d bytes" % (ok, region, len(pl)))
        if pl: log("  first 48: %s" % pl[:48].hex())
        return pl

    def bl_write_chunk(self, seq, offset, data):
        """Write chunk. Region's high byte = 0 before 0x4000fd00, then +1 per 64KB
        block starting at 0x4000fd00 (decoded from flash2.pcap stage 2)."""
        if offset < 0x4000fd00:
            region_high = 0
        else:
            region_high = 1 + ((offset - 0x4000fd00) >> 16)
        region = (region_high << 16) | 0x04F0
        pl = struct.pack('<II', offset, len(data)) + data
        ok, size, _, resp_region, _ = self.bl_cmd(seq, region, pl)
        if resp_region & 0xFF == 0xFF:
            return True
        return False

    # === Stage 2b: upload LDRAppend.bin + switch to RAMLoader ===

    def stage2b_upload_ldr(self, ldr_path, base=0x40000000, chunk=256):
        with open(ldr_path, 'rb') as f:
            blob = f.read()
        total = len(blob)
        # Pre-upload BL commands from flash2.pcap frames 5790, 5796, 5802:
        #  region=0x0001f0 (empty) — flash info query (bl_flash_info already does this)
        #  region=0x0009f0 body=[addr:4LE][size:4LE] — allocate RAM region (THE MISSING PIECE)
        #  region=0x000df0 (empty) — commit allocation
        log("  Allocating RAM region 0x%08x size 0x%x (region=0x0009f0)" % (base, total))
        ok, _, _, resp, _ = self.bl_cmd(0, 0x0009F0, struct.pack('<II', base, total))
        log("  Alloc reply region=0x%06x" % resp)
        log("  Commit alloc (region=0x000df0)")
        ok, _, _, resp, _ = self.bl_cmd(1, 0x000DF0, b'')
        log("  Commit reply region=0x%06x" % resp)
        log("  Uploading LDRAppend.bin %d B in %d chunks of %d" % (total, (total+chunk-1)//chunk, chunk))
        off = 0
        seq = 2
        t0 = time.time()
        while off < total:
            data = blob[off:off+chunk]
            if len(data) < chunk:
                data = data + b'\xFF' * (chunk - len(data))
            if not self.bl_write_chunk(seq, base + off, data):
                log("  ERROR: write failed at 0x%08x" % (base + off))
                return False
            seq = (seq + 1) & 0xFF
            off += chunk
            if off % (chunk * 64) == 0:
                dt = time.time() - t0
                log("  %d / %d (%.0f%%) %.0f B/s" % (off, total, off*100/total, off/max(dt,0.01)))
        log("  LDR upload complete in %.1fs" % (time.time()-t0))
        # End-of-writes marker from pcap frame 10056: region=0x020af0 empty body
        log("  End-of-writes marker (region=0x020af0)")
        ok, _, _, resp, _ = self.bl_cmd(seq, 0x020AF0, b'')
        log("  EOW reply region=0x%06x" % resp)
        seq = (seq + 1) & 0xFF
        # Final JUMP: region=0x0205f0 body=entry_addr_LE
        log("  Sending final JUMP command (region=0x0205f0 addr=0x%08x)" % base)
        ok, _, _, resp_region, _ = self.bl_cmd(seq, 0x0205F0, struct.pack('<I', base))
        log("  JUMP reply region=0x%06x" % resp_region)
        return True

    def stage2b_switch_ramload(self):
        """Real vendor trigger sequence — decoded from flash2.pcap frames 10139-10151
        at device address 2 (the BB). Previous attempt mis-interpreted frames
        10097-10130 as endpoint feature ops; they are USB *hub* port suspend/reset
        at device address 1 (host-side, Linux kernel handles port state)."""
        log("  draining pending frames before trigger...")
        for _ in range(30):
            r = self.rx(200)
            if r is None: break
            self.auto_seq_ack(r)
        # Critical: SET_CONFIGURATION(0) unconfigure right after JUMP+SEQ_ACK — pcap frame 10079.
        try:
            self.dev.ctrl_transfer(0x00, 0x09, 0x0000, 0, None, timeout=3000)
            log("  SET_CONFIGURATION(0) ok (post-JUMP unconfigure, pcap frame 10079)")
        except Exception as e:
            log("  SET_CONFIGURATION(0) -> %s" % e)
        # Pcap waits 2.1s between SET_CONFIG(0) and the GET_DESCRIPTOR pre-amble;
        # during that window Windows does a hub port suspend/resume. On Linux we
        # just sleep — do NOT reset (USBDEVFS_RESET causes full re-enumeration with
        # a new device number, which breaks the subsequent bulk handshake).
        log("  post-SET_CONFIG(0) settle 2.1s (pcap 113.56->115.69)")
        time.sleep(2.1)

        # Pre-amble: 3x GET_DESCRIPTOR + GET_STATUS, matches pcap frames 10131-10137.
        # Device-side re-settle after BL upload before accepting vendor cmds.
        for name, rt, req, val, idx, length in [
            ('GET_DESCRIPTOR DEVICE',  0x80, 0x06, 0x0100, 0, 18),
            ('GET_DESCRIPTOR CONFIG9', 0x80, 0x06, 0x0200, 0, 9),
            ('GET_DESCRIPTOR CONFIG46',0x80, 0x06, 0x0200, 0, 46),
            ('GET_STATUS device',     0x80, 0x00, 0x0000, 0, 2),
        ]:
            try:
                r = self.dev.ctrl_transfer(rt, req, val, idx, length, timeout=3000)
                log("  pre %s -> %s" % (name, bytes(r).hex()))
            except Exception as e:
                log("  pre %s -> %s" % (name, e))

        payload_ab = bytes.fromhex("5e040100644a000a25000204")
        seq = [
            (0x40, 0xAB, 0x0000, 0,    payload_ab, 'OUT  0xAB payload (begin LDR)'),
            (0x40, 0xAC, 0xBFBF, 0,    b'',         'OUT  0xAC wVal=0xBFBF'),
            (0xC0, 0xA5, 0x0000, 1,    2,           'IN   0xA5 idx=1 len=2'),
            (0xC0, 0xAE, 0x0000, 1,    2,           'IN   0xAE idx=1 len=2'),
            (0xC0, 0xA8, 0x0000, 1,    5,           'IN   0xA8 idx=1 len=5'),
            (0xC0, 0xA8, 0x0000, 1,    11,          'IN   0xA8 idx=1 len=11'),
        ]
        for rt, req, val, idx, data_or_len, name in seq:
            try:
                r = self.dev.ctrl_transfer(rt, req, val, idx, data_or_len, timeout=3000)
                if isinstance(data_or_len, int):
                    log("  ok: %s -> %s" % (name, bytes(r).hex() if r is not None else 'None'))
                else:
                    log("  ok: %s (%d B)" % (name, r))
            except Exception as e:
                log("  %s -> %s" % (name, e))
        # SET_CONFIGURATION(1) via pyusb first — matches pcap frame 10151.
        try:
            self.dev.ctrl_transfer(0x00, 0x09, 0x0001, 0, None, timeout=3000)
            log("  ok: SET_CONFIGURATION(1)")
        except Exception as e:
            log("  SET_CONFIGURATION(1) -> %s" % e)
        # Now switch to raw usbfs IMMEDIATELY to pre-queue bulk IN URBs on EP 0x82.
        # The pcap shows the device opening its bulk pipe within ~200 ms after SET_CONFIG(1);
        # pyusb's sync bulk_read misses that window and times out. Pre-submitted URBs win.
        import fcntl, ctypes
        busnum = self.dev.bus
        devnum = self.dev.address
        usbfs_path = "/dev/bus/usb/%03d/%03d" % (busnum, devnum)
        USBDEVFS_SUBMITURB     = 0x8038550a
        USBDEVFS_REAPURBNDELAY = 0x4008550d
        USBDEVFS_CLAIMINTERFACE = 0x8004550f
        # struct usbdevfs_urb: type:B endpoint:B status:i flags:I buffer:ptr buffer_length:i
        # actual_length:i start_frame:i number_of_packets_or_stream_id:i error_count:i signr:I usercontext:ptr
        class UsbdevfsUrb(ctypes.Structure):
            _fields_ = [
                ('type', ctypes.c_ubyte),
                ('endpoint', ctypes.c_ubyte),
                ('status', ctypes.c_int),
                ('flags', ctypes.c_uint),
                ('buffer', ctypes.c_void_p),
                ('buffer_length', ctypes.c_int),
                ('actual_length', ctypes.c_int),
                ('start_frame', ctypes.c_int),
                ('number_of_packets', ctypes.c_int),
                ('error_count', ctypes.c_int),
                ('signr', ctypes.c_uint),
                ('usercontext', ctypes.c_void_p),
            ]
        URB_TYPE_BULK = 3
        # Release pyusb's claim (interface will be reclaimed via usbfs)
        try: usb.util.release_interface(self.dev, 0)
        except Exception as e: log("  release before raw -> %s" % e)
        try: usb.util.dispose_resources(self.dev)
        except: pass
        try:
            usbfs_fd = os.open(usbfs_path, os.O_RDWR)
        except Exception as e:
            log("  open %s -> %s" % (usbfs_path, e))
            self.dev = None; return False
        # Claim interface 0 via usbfs
        iface = ctypes.c_uint(0)
        try:
            fcntl.ioctl(usbfs_fd, USBDEVFS_CLAIMINTERFACE, iface)
            log("  usbfs claim iface 0 ok")
        except Exception as e:
            log("  usbfs claim -> %s" % e)
        # Pre-submit 3x bulk IN URBs on EP 0x82 (64B each) THEN send ECHO OUT on EP 0x02.
        # Pcap frame 10154 shows host sends OUT ECHO `00 00 10 00 01 FF 00 00 + 8B random` first.
        in_bufs = []
        urbs = []
        for i in range(3):
            buf = (ctypes.c_ubyte * 64)()
            urb = UsbdevfsUrb()
            urb.type = URB_TYPE_BULK
            urb.endpoint = 0x82
            urb.buffer = ctypes.cast(buf, ctypes.c_void_p).value
            urb.buffer_length = 64
            urb.actual_length = 0
            try:
                fcntl.ioctl(usbfs_fd, USBDEVFS_SUBMITURB, urb)
                log("  pre-submitted IN urb #%d on EP 0x82" % i)
                in_bufs.append(buf); urbs.append(urb)
            except Exception as e:
                log("  SUBMITURB #%d -> %s" % (i, e)); break
        # Send ECHO OUT on EP 0x02 via a raw URB — triggers device to respond on EP 0x82
        import struct as _struct
        echo_pl = _struct.pack('<BBHBBBB', 0, 0, 16, 0x01, 0xFF, 0, 0) + os.urandom(8)
        out_buf = (ctypes.c_ubyte * len(echo_pl))(*echo_pl)
        out_urb = UsbdevfsUrb()
        out_urb.type = URB_TYPE_BULK
        out_urb.endpoint = 0x02
        out_urb.buffer = ctypes.cast(out_buf, ctypes.c_void_p).value
        out_urb.buffer_length = len(echo_pl)
        try:
            fcntl.ioctl(usbfs_fd, USBDEVFS_SUBMITURB, out_urb)
            log("  submitted ECHO OUT on EP 0x02 (%d B): %s" % (len(echo_pl), echo_pl.hex()))
            urbs.append(out_urb); in_bufs.append(out_buf)
        except Exception as e:
            log("  OUT SUBMIT -> %s" % e)
        # Device transitioning. Poll for URB completions for up to 5 seconds.
        import array as _array
        got = 0
        t_end = time.time() + 5.0
        while time.time() < t_end and got < len(urbs):
            completed_buf = _array.array('L', [0])  # void*
            try:
                fcntl.ioctl(usbfs_fd, USBDEVFS_REAPURBNDELAY, completed_buf, True)
                # Find which urb this corresponds to by matching ctypes.addressof
                reaped_ptr = completed_buf[0]
                matched = None
                for i, u in enumerate(urbs):
                    if ctypes.addressof(u) == reaped_ptr:
                        matched = i; break
                if matched is None:
                    log("  reaped unknown urb ptr=0x%x" % reaped_ptr)
                else:
                    u = urbs[matched]
                    log("  reaped urb #%d actual=%d status=%d" % (matched, u.actual_length, u.status))
                    if u.actual_length > 0:
                        data = bytes(in_bufs[matched][:u.actual_length])
                        log("    data: %s" % data.hex())
                got += 1
            except OSError as e:
                if e.errno == 11:  # EAGAIN
                    time.sleep(0.05); continue
                log("  reap -> %s" % e); break
        log("  reaped %d/%d urbs — closing usbfs" % (got, len(urbs)))
        try: os.close(usbfs_fd)
        except: pass
        self.dev = None
        return True

    # === Stage 3: 8001 RAMLoader ===

    def stage3_open(self):
        log("=== Stage 3: wait for 0fca:8001 RAMLoader ===")
        time.sleep(2.5)
        self.dev = self.find(0x8001, timeout=90)
        if not self.dev:
            log("ERROR: 0fca:8001 did not appear"); return False
        log("  Found 8001")
        time.sleep(1.0)
        self.claim()
        self.seq = 0
        self.handshake(include_extprop=False)
        log("  Barry handshake done on 8001")
        ch = self.select_mode(b'RIM-RAMLoader\x00\x00\x00\x00\x01')
        if ch is None:
            log("ERROR: SELECT_MODE RAMLoader rejected on 8001"); return False
        log("  SELECT_MODE RAMLoader ACCEPTED ch=%d" % ch)
        self.ch = ch
        if not self.open_socket(ch):
            log("ERROR: OPEN_SOCKET failed"); return False
        log("  OPEN_SOCKET ok")
        for _ in range(3): self.rx(400)
        return True

    def ram_probe_f3(self):
        """0xF3 GET_INFO — channel-alive probe."""
        log("  0xF3 GET_INFO")
        ok, size, _, region, pl = self.bl_cmd(0, 0x0000F3)
        log("  F3 reply: crc_ok=%s region=0x%06x payload=%d bytes" % (ok, region, len(pl)))
        if pl: log("  info: %s" % pl[:32].hex())
        return pl

    def ram_read(self, addr, length):
        """0xDC READ(addr, length). Packet: [size:4][seq:1][region:3][addr:4LE][length:4LE][field3:4LE]."""
        pl = struct.pack('<III', addr, length, 0)
        ok, size, _, region, data = self.bl_cmd(1, 0x0000DC, pl)
        if region & 0xFF == 0xFF:
            return data
        log("  0xDC region=0x%06x (expected ...FF)" % region)
        return None


def do_probe():
    bb = BBRam()
    r1 = bb.stage1_trigger_drop()
    if r1 is False: return 1
    if r1 == "already-open":
        log("Skipping stage 2 — BL already open on 8004 ch=%d" % bb.ch)
    else:
        if not bb.stage2_open_bl(): return 1
    bb.bl_handshake()
    time.sleep(0.3)
    bb.bl_flash_info()
    log("=== PROBE DONE. Device is in BL mode on 0001. Pull battery to recover to normal. ===")
    return 0


def do_full_flow(ldr_path, from_0001=False, dump_path=None, dump_addr=0, dump_len=0):
    bb = BBRam()
    if from_0001:
        log("=== --from-0001: skipping stage 1 ===")
        bb.dev = bb.find(0x0001, timeout=10)
        if not bb.dev:
            log("ERROR: 0fca:0001 not present"); return 1
        bb.claim(); bb.seq = 0
        bb.handshake(include_extprop=False)
        log("  Barry handshake done on 0001")
        ch = bb.select_mode(b'RIM-BootLoader\x00\x00\x01')
        if ch is None:
            log("ERROR: SELECT_MODE BL rejected on 0001"); return 1
        bb.ch = ch
        if not bb.open_socket(ch):
            log("ERROR: OPEN_SOCKET failed"); return 1
        log("  OPEN_SOCKET ok (ch=%d)" % ch)
    else:
        r1 = bb.stage1_trigger_drop()
        if r1 is False: return 1
        if r1 is True:
            if not bb.stage2_open_bl(): return 1
    bb.bl_handshake()
    time.sleep(0.3)
    bb.bl_flash_info()
    if not bb.stage2b_upload_ldr(ldr_path): return 1
    bb.stage2b_switch_ramload()
    if not bb.stage3_open(): return 1
    time.sleep(0.5)
    bb.ram_probe_f3()
    if dump_path:
        log("=== Dumping NAND 0x%x length 0x%x → %s ===" % (dump_addr, dump_len, dump_path))
        with open(dump_path, 'wb') as f:
            off = 0
            CHUNK = 0x1000
            while off < dump_len:
                n = min(CHUNK, dump_len - off)
                data = bb.ram_read(dump_addr + off, n)
                if data is None:
                    log("  ERROR at offset 0x%x" % off); return 1
                f.write(data)
                off += n
                if off % 0x10000 == 0:
                    log("  dumped %d / %d" % (off, dump_len))
        log("  dump complete: %d bytes" % off)
    log("=== Flow done. Device in RAMLoader on 8001. Pull battery to recover. ===")
    return 0


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--probe', action='store_true',
                   help='Stages 1+2a only: reach BL-open on 0001 and read flash info. SAFE.')
    p.add_argument('--upload-ldr', action='store_true',
                   help='Stages 1→2b→3: upload LDRAppend.bin and reach RAMLoader on 8001.')
    p.add_argument('--from-0001', action='store_true',
                   help='Skip stage 1 (device already on 0fca:0001).')
    p.add_argument('--ldr-path', default='LDRAppend.bin', help='Path to LDRAppend.bin')
    p.add_argument('--dump', metavar='FILE', help='Dump NAND from --dump-addr length --dump-len')
    p.add_argument('--dump-addr', type=lambda s: int(s, 0), default=0)
    p.add_argument('--dump-len', type=lambda s: int(s, 0), default=0)
    args = p.parse_args()
    if args.probe:
        sys.exit(do_probe())
    if args.upload_ldr or args.dump:
        sys.exit(do_full_flow(args.ldr_path, from_0001=args.from_0001,
                               dump_path=args.dump, dump_addr=args.dump_addr, dump_len=args.dump_len))
    p.print_help()
    sys.exit(1)


if __name__ == '__main__':
    main()
