#!/usr/bin/env python3 -u
"""BootLoader NVS probe — read flash info and test read commands.

Opens the BootLoader via the RESET trick, reads flash info,
and probes for flash-read regions that could read NVS data.

No writes. No erases. Read-only probe.
"""
import usb.core, usb.util, struct, sys, time, os, binascii

EP_OUT = 0x02; EP_IN = 0x82
LOG = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/bl_nvs_probe.log'

def log(msg):
    print(msg, flush=True)
    with open(LOG, 'a') as f:
        f.write(msg + '\n')

seq_ctr = [0]

class BBFlash:
    def __init__(self):
        self.dev = None
        self.bl_ch = None
        self.seq = 0

    def _claim(self):
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
            except: pass
        try: self.dev.set_configuration()
        except: pass
        usb.util.claim_interface(self.dev, 0)

    def next_seq(self):
        s = self.seq; self.seq = (s + 1) & 0xFF; return s

    def build_cp(self, op, ch=0xFF, fl=0, pl=b''):
        return struct.pack('<HH', 0, 8 + len(pl)) + struct.pack('BBBB', op, ch, fl, self.next_seq()) + pl

    def barry(self, sock, data):
        return struct.pack('<HH', sock, 4 + len(data)) + data

    def tx(self, data):
        self.dev.write(EP_OUT, data, timeout=5000)

    def rx(self, t=5000):
        try: return bytes(self.dev.read(EP_IN, 65536, timeout=t))
        except usb.core.USBTimeoutError: return None
        except usb.core.USBError: return None

    def auto_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            self.tx(self.build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00' * 4))
            return True
        return False

    def drain(self, t=1000):
        while True:
            r = self.rx(t)
            if r is None: break
            self.auto_seq(r)
            t = 300

    def read_bl(self, timeout=5000, max_reads=20):
        for _ in range(max_reads):
            r = self.rx(timeout)
            if r is None: return None
            if self.auto_seq(r): continue
            sock = r[0] | (r[1] << 8) if len(r) >= 4 else -1
            if sock == self.bl_ch and len(r) > 4:
                return r[4:]
            timeout = 2000
        return None

    def connect(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev:
            log("No device"); return False
        self._claim()
        self.seq = 0
        self.tx(self.build_cp(1, 0xFF, pl=os.urandom(8)))
        for _ in range(3):
            r = self.rx()
            if r and len(r) >= 8 and r[4] == 2: break
        for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                              (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                              (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
            self.tx(self.build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
            for _ in range(5):
                r = self.rx(2000)
                if r is None or (len(r) >= 8 and r[4] == 6): break
        self.drain(500)
        return True

    @staticmethod
    def bl_build(seq, region, data=b''):
        region_bytes = bytes([(region >> 16) & 0xFF, (region >> 8) & 0xFF, region & 0xFF])
        total_size = 4 + 1 + 3 + len(data)
        payload = struct.pack('<I', total_size) + struct.pack('B', seq) + region_bytes + data
        crc = binascii.crc32(payload) & 0xFFFFFFFF
        return struct.pack('<I', crc) + payload

    @staticmethod
    def bl_parse(data):
        if len(data) < 8:
            return False, 0, 0, 0, data
        crc_recv = struct.unpack_from('<I', data, 0)[0]
        rest = data[4:]
        crc_calc = binascii.crc32(rest) & 0xFFFFFFFF
        size = struct.unpack_from('<I', rest, 0)[0]
        seq = rest[4] if len(rest) > 4 else 0
        region = 0
        if len(rest) > 7:
            region = (rest[5] << 16) | (rest[6] << 8) | rest[7]
        payload = rest[8:] if len(rest) > 8 else b''
        return crc_recv == crc_calc, size, seq, region, payload

    def bl_cmd(self, seq, region, data=b''):
        self.drain(500)
        pkt = self.bl_build(seq, region, data)
        self.tx(self.barry(self.bl_ch, pkt))
        resp = self.read_bl()
        if resp is None:
            return False, 0, 0, 0, b''
        return self.bl_parse(resp)


def try_bootloader(bb):
    log("Opening BootLoader via RESET trick...")
    bb.bl_ch = None
    bb.seq = 0

    if not bb.connect():
        return False

    # Open Desktop first (the Desktop-first trick)
    log("  Opening Desktop first...")
    padded = ('RIM Desktop' + '\x00' * 16)[:16].encode('ascii')
    bb.tx(bb.build_cp(7, 0xFF, pl=padded))
    desktop_ch = None
    for _ in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            if r[4] == 8:
                desktop_ch = r[5]
                log("  Desktop ACCEPTED ch=%d" % desktop_ch)
                break
            elif r[4] == 9:
                log("  Desktop rejected")
                break
    bb.drain(1000)

    # Try BootLoader directly
    bb.tx(bb.build_cp(7, 0xFF, pl=b'RIM-BootLoader\x00\x00\x01'))
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            if r[4] == 8:
                bb.bl_ch = r[5]
                log("  Direct (after Desktop): BootLoader ACCEPTED ch=%d" % bb.bl_ch)
                bb.tx(bb.build_cp(0x0A, bb.bl_ch, pl=struct.pack('<I', 0x00031000)))
                for _ in range(10):
                    r2 = bb.rx(5000)
                    if r2 is None: break
                    if bb.auto_seq(r2): continue
                    if len(r2) >= 8 and r2[4] == 0x10: break
                bb.drain(500)
                return True
            elif r[4] == 9:
                log("  Direct (after Desktop): rejected — trying RESET trick")
                break

    # Try USB DEVFS reset (resets USB bus only, not the BB device)
    log("  Trying USB device reset instead of Barry RESET...")
    try: usb.util.release_interface(bb.dev, 0)
    except: pass
    try: bb.dev.reset()
    except usb.core.USBError as e:
        log("  USB reset error: %s" % e)

    time.sleep(3)
    bb.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not bb.dev:
        log("  Device lost after USB reset, waiting...")
        for w in range(30):
            time.sleep(2)
            bb.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
            if bb.dev:
                log("  Device back after %ds" % ((w + 1) * 2))
                break
    if not bb.dev:
        log("  Device didn't come back")
        return False

    time.sleep(1)
    bb.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not bb.dev:
        return False
    bb._claim()
    bb.seq = 0

    # Light re-negotiate
    bb.tx(bb.build_cp(1, 0xFF, pl=os.urandom(8)))
    for _ in range(3):
        r = bb.rx()
        if r and len(r) >= 8 and r[4] == 2: break

    for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                          (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                          (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
        bb.tx(bb.build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = bb.rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6): break

    # Try BootLoader
    bb.tx(bb.build_cp(7, 0xFF, pl=b'RIM-BootLoader\x00\x00\x01'))
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            if r[4] == 8:
                bb.bl_ch = r[5]
                log("  RESET trick: BootLoader ACCEPTED ch=%d" % bb.bl_ch)
                bb.tx(bb.build_cp(0x0A, bb.bl_ch, pl=struct.pack('<I', 0x00031000)))
                for _ in range(10):
                    r2 = bb.rx(5000)
                    if r2 is None: break
                    if bb.auto_seq(r2): continue
                    if len(r2) >= 8 and r2[4] == 0x10: break
                bb.drain(500)
                return True
            elif r[4] == 9:
                log("  RESET trick: still rejected")
                return False

    return False


def hexdump(data, offset=0, width=16):
    for i in range(0, len(data), width):
        chunk = data[i:i+width]
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        log("    %04x: %s  |%s|" % (offset + i, chunk.hex(), asc))


def main():
    # Clear log
    with open(LOG, 'w') as f:
        f.write("BootLoader NVS Probe — %s\n" % time.strftime('%Y-%m-%d %H:%M:%S'))
        f.write("=" * 60 + "\n")

    bb = BBFlash()

    if not try_bootloader(bb):
        log("Failed to open BootLoader")
        return

    # Handshake
    log("\n=== BootLoader Handshake ===")
    bb.drain(500)
    bb.tx(bb.barry(bb.bl_ch, b'\x06\x06'))
    resp = bb.read_bl()
    if resp:
        ok, size, seq, region, payload = bb.bl_parse(resp)
        log("  Handshake: crc_ok=%s region=0x%06x payload=%dB" % (ok, region, len(payload)))
        if payload:
            log("  Raw: %s" % resp[:20].hex())
    else:
        # Try double handshake (from pcap)
        log("  No response, trying double handshake...")
        bb.tx(bb.barry(bb.bl_ch, b'\x06\x06'))
        resp = bb.read_bl()
        if resp:
            ok, size, seq, region, payload = bb.bl_parse(resp)
            log("  Handshake2: crc_ok=%s region=0x%06x" % (ok, region))
        else:
            log("  Handshake FAILED — no response")
            return

    time.sleep(0.3)

    # Read flash info
    log("\n=== Flash Info (region 0x0001F0) ===")
    ok, size, seq, region, payload = bb.bl_cmd(0, 0x0001F0)
    log("  crc_ok=%s region=0x%06x payload=%dB" % (ok, region, len(payload)))
    if ok and payload:
        hexdump(payload, 0, 32)

        # Parse flash info structure
        if len(payload) >= 16:
            flash_flags = struct.unpack_from('<I', payload, 0)[0]
            log("\n  Flash flags: 0x%08x" % flash_flags)

            # Look for sector table in the flash info
            # The flash info should contain sector addresses and sizes
            for i in range(0, min(len(payload), 256), 4):
                v = struct.unpack_from('<I', payload, i)[0]
                if 0x40000000 <= v <= 0x4FFFFFFF:
                    log("  addr at offset %d: 0x%08x" % (i, v))

    # Probe for a flash READ region
    # Based on the pcap: INFO=0x01, WRITE=0x04, VERIFY=0x05, ERASE=0x09, INIT_WRITE=0x0D, FINISH=0x0A
    # Missing: 0x02, 0x03, 0x06, 0x07, 0x08, 0x0B, 0x0C
    # 0x02 or 0x03 could be READ
    log("\n=== Probing read regions ===")
    NVS_BASE = 0x479FFFFC

    # Try each candidate region with NVS address as param
    for region_low in range(0x00, 0x10):
        if region_low in (0x01, 0x04, 0x05, 0x09, 0x0A, 0x0D):
            continue  # skip known regions
        region = (region_low << 4) | 0xF0
        log("\n  Region 0x%06x (bare):" % region)
        ok, size, rseq, rregion, rpayload = bb.bl_cmd(0, region)
        log("    crc_ok=%s region=0x%06x payload=%dB %s" % (
            ok, rregion, len(rpayload),
            rpayload[:16].hex() if rpayload else ''))

        if rpayload and len(rpayload) > 8:
            log("    GOT DATA!")
            hexdump(rpayload[:64])

        # Also try with NVS address as data
        log("  Region 0x%06x (addr=0x%08x):" % (region, NVS_BASE))
        addr_data = struct.pack('<I', NVS_BASE)
        ok, size, rseq, rregion, rpayload = bb.bl_cmd(0, region, addr_data)
        log("    crc_ok=%s region=0x%06x payload=%dB %s" % (
            ok, rregion, len(rpayload),
            rpayload[:16].hex() if rpayload else ''))
        if rpayload and len(rpayload) > 8:
            log("    GOT DATA!")
            hexdump(rpayload[:64])

    # Try higher regions: 0x0101F0, 0x0102F0 etc.
    log("\n=== Probing segment 1+ regions ===")
    for seg in range(1, 4):
        for region_low in [0x00, 0x01, 0x02, 0x03, 0x06, 0x07, 0x08]:
            region = (seg << 16) | (region_low << 4) | 0xF0
            ok, size, rseq, rregion, rpayload = bb.bl_cmd(0, region)
            if rpayload and len(rpayload) > 8:
                log("  Region 0x%06x: %dB data!" % (region, len(rpayload)))
                hexdump(rpayload[:32])
            elif rregion != 0:
                log("  Region 0x%06x: region=0x%06x payload=%dB" % (region, rregion, len(rpayload)))

    # Try VERIFY (0x05F0) with NVS address — might return a checksum of flash data
    log("\n=== Verify region (0x0005F0) with NVS addr ===")
    ok, size, rseq, rregion, rpayload = bb.bl_cmd(0, 0x0005F0, struct.pack('<I', NVS_BASE))
    log("  crc_ok=%s region=0x%06x payload=%dB %s" % (
        ok, rregion, len(rpayload), rpayload.hex() if rpayload else ''))

    # Try with just 0x40000000 (should be known from the pcap write)
    log("\n=== Verify region (0x0205F0) for segment 2 ===")
    ok, size, rseq, rregion, rpayload = bb.bl_cmd(0, 0x0205F0, struct.pack('<I', 0))
    log("  crc_ok=%s region=0x%06x payload=%dB %s" % (
        ok, rregion, len(rpayload), rpayload.hex() if rpayload else ''))

    log("\n=== Done ===")
    log("Log saved to %s" % LOG)


if __name__ == '__main__':
    main()
