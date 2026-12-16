#!/usr/bin/env python3
"""
BB 9900 BootLoader flash tool for Linux.
Decoded from flash2.pcap (CRC32-verified protocol on EP2 via Barry).

BootLoader protocol (on Barry socket after SELECT_MODE "RIM-BootLoader"):
  Handshake: 0x06 0x06  →  flash info response
  Read:      [CRC32:4LE][size:4LE][seq:1][00 01 F0][...]  →  flash layout
  Erase:     [CRC32:4LE][size:4LE][seq:1][00 09 F0][addr:4LE][len:4LE]
  InitWrite: [CRC32:4LE][size:4LE][seq:1][00 0D F0]
  Write:     [CRC32:4LE][size:4LE][seq:1][00 04 F0][offset:4LE][chunklen:4LE][data:256]
  OK reply:  region high nibble = 0xF (e.g., 0x0004FF for write OK)

Usage:
  python3 -Iu bb_flash_linux.py --info          # read flash info
  python3 -Iu bb_flash_linux.py --erase-only    # erase AMSS → dload on reboot
  python3 -Iu bb_flash_linux.py --interrupt      # start erase, USB reset = dload
"""
import struct, time, os, sys, binascii, argparse
try:
    import usb.core, usb.util
except ImportError:
    print("pip install pyusb"); sys.exit(1)

EP = 0x02; EPI = 0x82

def log(msg):
    print("[%s] %s" % (time.strftime('%H:%M:%S'), msg))
    sys.stdout.flush()


class BBFlash:
    def __init__(self):
        self.dev = None
        self.seq = 0
        self.bl_ch = None  # BootLoader channel number

    def _claim(self):
        try:
            if self.dev.is_kernel_driver_active(0):
                self.dev.detach_kernel_driver(0)
        except: pass
        try:
            usb.util.dispose_resources(self.dev)
        except: pass
        usb.util.claim_interface(self.dev, 0)

    def _release_and_reclaim(self):
        usb.util.release_interface(self.dev, 0)
        time.sleep(0.3)
        self.dev = usb.core.find(idVendor=0x0fca)
        if not self.dev: return False
        self._claim()
        return True

    def next_seq(self):
        s = self.seq; self.seq = (s + 1) & 0xFF; return s

    def build_cp(self, op, ch=0xFF, fl=0, pl=b''):
        return struct.pack('<BBHBBBB', 0, 0, 8+len(pl), op, ch, fl, self.next_seq()) + pl

    def barry(self, sock, data):
        return struct.pack('<HH', sock, 4+len(data)) + data

    def tx(self, data):
        self.dev.write(EP, data, timeout=5000)

    def rx(self, t=5000):
        try: return bytes(self.dev.read(EPI, 65536, timeout=t))
        except usb.core.USBTimeoutError: return None
        except usb.core.USBError: return None

    def auto_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            self.tx(self.build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00'*4))
            return True
        return False

    def read_bl(self, timeout=5000, max_reads=20):
        """Read from BootLoader socket, skipping progress on socket 0."""
        for _ in range(max_reads):
            r = self.rx(timeout)
            if r is None: return None
            if self.auto_seq(r): continue
            if len(r) >= 4:
                sock = struct.unpack_from('<H', r, 0)[0]
                if sock == self.bl_ch:
                    return r[4:]
            timeout = 1000
        return None

    # --- Barry negotiation (same as bb9900_rootkit.py) ---

    def connect(self):
        log("Finding BB 9900...")
        # Wait for 8004 (normal mode), skip 0001 (BootROM)
        for _ in range(15):
            self.dev = usb.core.find(idVendor=0x0fca, idProduct=0x8004)
            if self.dev:
                break
            d = usb.core.find(idVendor=0x0fca)
            if d:
                log("  Found %04X:%04X — waiting for 8004..." % (d.idVendor, d.idProduct))
            time.sleep(2)
        if not self.dev:
            log("ERROR: No BB 9900 in normal mode (8004)"); return False

        log("Found %04X:%04X" % (self.dev.idVendor, self.dev.idProduct))
        try:
            self.dev.reset()
            time.sleep(3)
            self.dev = usb.core.find(idVendor=0x0fca, idProduct=0x8004)
            if not self.dev:
                # Wait for 8004 after USB reset (device may cycle through BootROM)
                for _ in range(15):
                    time.sleep(2)
                    self.dev = usb.core.find(idVendor=0x0fca, idProduct=0x8004)
                    if self.dev: break
            if not self.dev:
                log("ERROR: Device gone after USB reset"); return False
        except usb.core.USBError:
            log("USB reset failed — continuing")
        self._claim()

        # ECHO
        self.tx(self.build_cp(1, 0xFF, pl=os.urandom(8)))
        for _ in range(3):
            r = self.rx()
            if r and len(r) >= 8 and r[4] == 2: break

        # Attribute negotiation
        for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                              (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                              (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
            self.tx(self.build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
            for _ in range(5):
                r = self.rx(2000)
                if r is None or (len(r) >= 8 and r[4] == 6): break

        # ExtProp
        self.tx(self.build_cp(0x1B, 0xFF, pl=struct.pack('<I', 1)))
        for _ in range(3): self.rx(2000)

        # Re-claim after attribute exchange
        if not self._release_and_reclaim():
            log("ERROR: Device gone after attributes"); return False

        log("Barry handshake complete")
        return True

    def open_desktop(self):
        """Open Desktop channel first (required for BootLoader, same as Bypass)."""
        log("Opening Desktop channel (prerequisite)...")
        self.tx(self.build_cp(7, 0xFF, pl=b'RIM Desktop\x00\x00\x00\x00\x00'))
        desktop_ch = None
        for _ in range(10):
            r = self.rx(5000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0:
                if r[4] == 8: desktop_ch = r[5]; break
                elif r[4] == 9: log("Desktop REJECTED"); return False
        if desktop_ch is None:
            log("Desktop timeout"); return False
        log("Desktop ch=%d" % desktop_ch)

        # Open socket on Desktop
        self.tx(self.build_cp(0x0A, desktop_ch, pl=struct.pack('<I', 0x00031000)))
        for _ in range(10):
            r = self.rx(5000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x10: break
        for _ in range(3): self.rx(500)
        return True

    def open_bootloader(self):
        """Open the BootLoader channel via SELECT_MODE."""
        # Desktop must be opened first
        if not self.open_desktop():
            return False

        log("Opening RIM-BootLoader channel...")
        # From pcap: mode name has trailing 0x01 flag
        self.tx(self.build_cp(7, 0xFF, pl=b'RIM-BootLoader\x00\x00\x01'))

        for _ in range(10):
            r = self.rx(5000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0:
                if r[4] == 8:
                    self.bl_ch = r[5]
                    log("BootLoader channel = %d" % self.bl_ch)
                    break
                elif r[4] == 9:
                    log("BootLoader REJECTED")
                    return False

        if self.bl_ch is None:
            log("BootLoader channel timeout"); return False

        # OPEN_SOCKET
        self.tx(self.build_cp(0x0A, self.bl_ch, pl=struct.pack('<I', 0x00031000)))
        for _ in range(10):
            r = self.rx(5000)
            if r is None: break
            if self.auto_seq(r): continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x10:
                log("Socket opened on ch %d" % self.bl_ch)
                break

        # Drain initial progress
        for _ in range(5): self.rx(500)
        return True

    # --- BootLoader protocol ---

    @staticmethod
    def bl_build(seq, region, data=b''):
        """Build a BootLoader packet: CRC32(payload) + payload."""
        region_bytes = bytes([(region >> 16) & 0xFF, (region >> 8) & 0xFF, region & 0xFF])
        total_size = 4 + 1 + 3 + len(data)
        payload = struct.pack('<I', total_size) + struct.pack('B', seq) + region_bytes + data
        crc = binascii.crc32(payload) & 0xFFFFFFFF
        return struct.pack('<I', crc) + payload

    @staticmethod
    def bl_parse(data):
        """Parse BootLoader response → (crc_ok, size, seq, region, payload)."""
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

    def drain_seq(self, timeout=20):
        """Drain and ACK any pending SEQ_HANDSHAKE packets.
        Short timeout (20ms) so the write hot-loop doesn't block 500ms/chunk."""
        while True:
            r = self.rx(timeout)
            if r is None:
                break
            if self.auto_seq(r):
                continue
            break

    def bl_cmd(self, seq, region, data=b''):
        """Send a BootLoader command and wait for the response."""
        self.drain_seq()
        pkt = self.bl_build(seq, region, data)
        self.tx(self.barry(self.bl_ch, pkt))
        resp = self.read_bl()
        if resp is None:
            return False, 0, 0, 0, b''
        return self.bl_parse(resp)

    def handshake(self):
        """BootLoader handshake: 0x06 0x06."""
        log("BootLoader handshake...")
        self.drain_seq()
        self.tx(self.barry(self.bl_ch, b'\x06\x06'))
        resp = self.read_bl()
        if resp:
            ok, size, seq, region, payload = self.bl_parse(resp)
            log("  Handshake: crc_ok=%s size=0x%04x seq=%d region=0x%06x" % (ok, size, seq, region))
            log("  Raw: %s" % resp[:20].hex())
            return True
        log("  No handshake response!")
        return False

    def read_flash_info(self):
        """Read flash layout (region 0x0001F0)."""
        log("Reading flash info...")
        ok, size, seq, region, payload = self.bl_cmd(0, 0x0001F0)
        log("  crc_ok=%s size=0x%04x region=0x%06x payload=%d bytes" % (ok, size, region, len(payload)))
        if ok and len(payload) > 0:
            log("  Flash info (first 64): %s" % payload[:64].hex())
        return ok, payload

    def erase_flash(self, addr=0x40000000, length=0x0002C230):
        """Erase flash (region 0x0009F0)."""
        log("Erasing flash at 0x%08x length=0x%08x..." % (addr, length))
        data = struct.pack('<II', addr, length)
        ok, size, seq, region, payload = self.bl_cmd(1, 0x0009F0, data)
        log("  crc_ok=%s region=0x%06x" % (ok, region))
        if region & 0xFF == 0xFF:
            log("  Erase OK!")
            return True
        else:
            log("  Erase response: region=0x%06x" % region)
            return False

    def init_write(self):
        """Init flash write mode (region 0x000DF0)."""
        log("Init write mode...")
        ok, size, seq, region, payload = self.bl_cmd(2, 0x000DF0)
        log("  crc_ok=%s region=0x%06x" % (ok, region))
        return ok

    def write_chunk(self, offset, data):
        """Write 256 bytes at offset (region 0x0004F0).

        Decoded from flash2.pcap: [offset:4LE][chunklen:4LE][data:256].
        """
        assert len(data) == 256, f"write_chunk needs exactly 256 bytes, got {len(data)}"
        payload = struct.pack('<II', offset, 256) + data
        ok, size, seq, region, resp = self.bl_cmd(3, 0x0004F0, payload)
        if region & 0xFF == 0xFF:
            return True
        log("  write_chunk at 0x%08x: region=0x%06x (expected 0x0004FF)" % (offset, region))
        return False

    def write_firmware(self, fw_data, base_addr=0x40000000, progress_cb=None):
        """Write full firmware image via BootLoader write protocol.

        1. init_write
        2. write 256-byte chunks
        3. Reports progress via callback(bytes_written, total_bytes)
        """
        total = len(fw_data)
        log("Writing %d bytes (%d chunks of 256)..." % (total, (total + 255) // 256))

        if not self.init_write():
            log("ERROR: init_write failed!")
            return False

        offset = 0
        while offset < total:
            chunk = fw_data[offset:offset+256]
            if len(chunk) < 256:
                chunk = chunk + b'\xFF' * (256 - len(chunk))

            if not self.write_chunk(base_addr + offset, chunk):
                log("ERROR: write_chunk failed at offset 0x%08x" % offset)
                return False

            offset += 256
            if progress_cb:
                progress_cb(offset, total)
            elif offset % (256 * 100) == 0:
                pct = offset * 100 // total
                log("  %d%% (%d / %d)" % (pct, offset, total))

        log("Write complete: %d bytes" % total)
        return True


def _try_open_bl(bb):
    """Attempt SELECT_MODE BootLoader + OPEN_SOCKET.  Returns True on success."""
    bb.tx(bb.build_cp(7, 0xFF, pl=b'RIM-BootLoader\x00\x00\x01'))
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.auto_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            if r[4] == 8:
                bb.bl_ch = r[5]
                log("BootLoader ACCEPTED ch=%d!" % bb.bl_ch)
                bb.tx(bb.build_cp(0x0A, bb.bl_ch, pl=struct.pack('<I', 0x00031000)))
                for _ in range(10):
                    r2 = bb.rx(5000)
                    if r2 is None: break
                    if bb.auto_seq(r2): continue
                    if len(r2) >= 8 and r2[0] == 0 and r2[1] == 0 and r2[4] == 0x10:
                        break
                for _ in range(3): bb.rx(500)
                return True
            elif r[4] == 9:
                return False
    return False


def try_bootloader(bb, retries=5, delay=2):
    """Open BootLoader using the RESET trick (decoded from flash2.pcap).

    Sequence: negotiate → SELECT_MODE BootLoader (rejected) → SB_COMMAND_RESET
    → release → re-negotiate → SELECT_MODE BootLoader (accepted).
    """
    for attempt in range(1, retries + 1):
        log("BootLoader attempt %d/%d..." % (attempt, retries))
        bb.bl_ch = None
        bb.seq = 0

        if not bb.connect():
            time.sleep(delay)
            continue

        # Try direct first (may work in 507 or already-reset state)
        if _try_open_bl(bb):
            return True

        # RESET trick: send SB_COMMAND_RESET (0x03), re-negotiate, retry
        log("  Rejected — sending RESET (0x03)...")
        bb.tx(bb.build_cp(0x03, 0xFF))
        r = bb.rx(3000)
        if r and len(r) >= 8 and r[4] == 0x04:
            log("  RESET_REPLY received")
        else:
            log("  No RESET reply, retrying...")
            time.sleep(delay)
            continue

        # After Barry RESET: release, wait for 8004 to reappear, light re-negotiate
        try:
            usb.util.release_interface(bb.dev, 0)
        except: pass
        bb.seq = 0

        # Wait for 8004 (device may cycle through BootROM in 507 state)
        bb.dev = None
        for w in range(45):
            time.sleep(1)
            bb.dev = usb.core.find(idVendor=0x0fca, idProduct=0x8004)
            if bb.dev: break
        if not bb.dev:
            log("  Device didn't come back after RESET")
            time.sleep(delay)
            continue
        time.sleep(1)
        # Re-find to get a fresh handle
        bb.dev = usb.core.find(idVendor=0x0fca, idProduct=0x8004)
        if not bb.dev:
            time.sleep(delay)
            continue
        bb._claim()

        # ECHO + attributes only (ExtProp not needed after RESET)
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

        # Now try BootLoader
        if _try_open_bl(bb):
            return True

        log("  Still rejected after RESET. Waiting %ds..." % delay)
        time.sleep(delay)

    log("Failed to open BootLoader after %d attempts" % retries)
    return False


def do_info(bb):
    if not try_bootloader(bb): return
    if not bb.handshake(): return
    time.sleep(0.3)
    ok, info = bb.read_flash_info()
    if ok:
        log("=== Flash Info (%d bytes) ===" % len(info))
        for i in range(0, min(len(info), 256), 16):
            log("  [%03d] %s" % (i, info[i:i+16].hex()))

def do_erase(bb):
    if not try_bootloader(bb): return
    if not bb.handshake(): return
    time.sleep(0.3)
    bb.read_flash_info()

    log("")
    log("*** ERASING AMSS — device will need dload to restore ***")
    if bb.erase_flash():
        log("Erased! Pull battery, re-insert → expect 05C6:9008 (dload mode)")
    else:
        log("Erase failed or rejected")

def do_interrupt(bb):
    if not try_bootloader(bb): return
    if not bb.handshake(): return
    time.sleep(0.3)
    bb.read_flash_info()

    log("")
    log("*** Starting erase + USB reset to trigger dload ***")
    data = struct.pack('<II', 0x40000000, 0x0002C230)
    pkt = bb.bl_build(1, 0x0009F0, data)
    bb.tx(bb.barry(bb.bl_ch, pkt))
    time.sleep(0.3)

    log("Resetting USB...")
    try:
        bb.dev.reset()
    except usb.core.USBError:
        pass

    log("Done. Pull battery, re-insert, check: lsusb | grep 05c6")

def do_507_then_bootloader(bb):
    """Trigger 507 error state, then open BootLoader."""
    import subprocess

    log("Step 1: Erasing net_rim_os to trigger 507 state...")
    log("  (This puts the device in a boot error — BootLoader should work)")

    # USB reset first
    try:
        d = usb.core.find(idVendor=0x0fca)
        if d: d.reset()
    except: pass
    time.sleep(5)

    # Erase net_rim_os via bjavaloader
    result = subprocess.run(['bjavaloader', 'erase', '-f', 'net_rim_os'],
                          capture_output=True, text=True, timeout=30)
    log("  bjavaloader erase: %s" % (result.stdout.strip() or result.stderr.strip() or "done"))

    log("Step 2: Waiting for device to reboot into 507 state...")
    time.sleep(10)

    log("Step 3: Trying BootLoader channel (up to 60 attempts)...")
    if try_bootloader(bb, retries=60, delay=3):
        log("BootLoader opened! Reading flash info...")
        if bb.handshake():
            time.sleep(0.1)
            bb.handshake()
            ok, info = bb.read_flash_info()
            if ok:
                log("Flash info: %d bytes" % len(info))
                log("=== BootLoader is LIVE from Linux! ===")
                return True

    log("BootLoader still not accessible. Device may need recovery.")
    return False


def do_write_firmware(bb, fw_path):
    """Erase AMSS, write firmware from file, reset."""
    if not os.path.isfile(fw_path):
        log("ERROR: firmware file not found: %s" % fw_path)
        return

    with open(fw_path, 'rb') as f:
        fw_data = f.read()
    log("Loaded firmware: %s (%d bytes)" % (fw_path, len(fw_data)))

    if not try_bootloader(bb):
        return

    log("*** STEP 1: Erase AMSS ***")
    if not bb.erase_flash():
        log("ERROR: erase failed!")
        return

    log("*** STEP 2: Write firmware ***")
    t0 = time.time()

    def progress(written, total):
        if written % (256 * 256) == 0 or written >= total:
            elapsed = time.time() - t0
            rate = written / elapsed if elapsed > 0 else 0
            eta = (total - written) / rate if rate > 0 else 0
            log("  %d / %d bytes (%.1f%%) %.0f B/s ETA %.0fs" % (
                written, total, written*100/total, rate, eta))

    if not bb.write_firmware(fw_data, progress_cb=progress):
        log("ERROR: write failed!")
        log("*** DEVICE MAY BE IN INCONSISTENT STATE ***")
        log("*** DO NOT RESET — try re-running write ***")
        return

    elapsed = time.time() - t0
    log("Write complete in %.1f seconds (%.0f B/s)" % (elapsed, len(fw_data)/elapsed))
    log("Reset device to boot with new firmware.")


def main():
    p = argparse.ArgumentParser(description='BB 9900 BootLoader (Linux, decoded from pcap)')
    p.add_argument('--info', action='store_true', help='Read flash info only')
    p.add_argument('--erase-only', action='store_true', help='Erase AMSS (dload on reboot)')
    p.add_argument('--interrupt', action='store_true', help='Erase + USB reset = dload')
    p.add_argument('--trigger-507', action='store_true',
                   help='Erase net_rim_os to get 507 state, then open BootLoader')
    p.add_argument('--write-firmware', metavar='FILE',
                   help='Erase AMSS and write firmware from .sfi file')
    args = p.parse_args()

    bb = BBFlash()

    if args.trigger_507:
        do_507_then_bootloader(bb)
    elif args.write_firmware:
        do_write_firmware(bb, args.write_firmware)
    elif args.info:
        do_info(bb)
    elif args.erase_only:
        do_erase(bb)
    elif args.interrupt:
        do_interrupt(bb)
    else:
        do_info(bb)

if __name__ == '__main__':
    main()
