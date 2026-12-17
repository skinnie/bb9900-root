#!/usr/bin/env python3 -u
"""Flash arbitrary data to BB 9900 via LDRAppend sock-2 protocol.

Requires: device already in 0fca:8001 RAMLoader state (use ramload_fix.py
to get there from BootROM 0fca:0001).

Protocol (from flash2.pcap RE + static LDRAppend analysis):
  47-frame preamble (from pcap) → D9 (read buffer B) →
  F5/F8 (file/partition query) →
  [EE(block) → FD(block,data) × N] × M → C0(0x40) commit → EF reset

Host sends ONLY: EE, FD, C0(0x40C0), EF(0x80EF).
Replies: EE→0xDE, FD→0xDF, C0→0x06, EF→0xC7.
DE and DF are REPLY opcodes, NOT host commands (do not send them).

No signature verification exists in LDRAppend's write path (confirmed
by 6-layer static audit of 0x40012F20→0x40015E0C→0x4000779C→0x40009580).
C0's verify = memcmp(write_buffer, readback). EF = GPIO reset.

Usage:
  python3 bb_ldr_flash.py <input.bin> [--start-block 0x0179] [--dry-run]
  python3 bb_ldr_flash.py --query-partitions
  python3 bb_ldr_flash.py --read-buffer-b
"""
import sys, os, time, struct, binascii, argparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import usb.core, usb.util

BLOCK_SIZE = 0x20000  # 128 KB per block (flash2.pcap: 16368 B × ~8 FD per EE)
FD_CHUNK = 16368      # max bytes per FD frame (0x3FF0)

def log(*a):
    print(time.strftime('%H:%M:%S'), *a, flush=True)


class LDRFlash:
    """Sock-2 protocol driver for LDRAppend flash operations."""

    def __init__(self, dev):
        self.dev = dev

    def rx(self, timeout=2000):
        try:
            return bytes(self.dev.read(0x82, 65536, timeout=timeout))
        except usb.core.USBTimeoutError:
            return None
        except usb.core.USBError:
            return None

    def rx_sock2(self, timeout=8000):
        end = time.time() + timeout / 1000.0
        buf = b""
        size = None
        while time.time() < end:
            r = self.rx(500)
            if r is None:
                continue
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
                continue
            if size is None:
                if len(r) < 4:
                    continue
                size = struct.unpack_from("<H", r, 2)[0]
                buf = r
            else:
                buf += r
            if len(buf) >= size:
                return buf
        return None

    @staticmethod
    def sock2_frame(cmd, payload=b""):
        inner_size = len(payload) + 8
        outer_size = inner_size + 4
        hdr = struct.pack("<HHH", 2, outer_size, inner_size)
        cmd_bytes = struct.pack("<H", cmd)
        body = hdr + cmd_bytes + payload
        crc = binascii.crc32(body[4:]) & 0xFFFFFFFF
        return body + struct.pack("<I", crc)

    def sock2_cmd(self, cmd, payload=b"", timeout=8000):
        frame = self.sock2_frame(cmd, payload)
        self.dev.write(0x02, frame, timeout=5000)
        return self.rx_sock2(timeout)

    @staticmethod
    def parse_sock2_reply(data):
        if data is None or len(data) < 8:
            return None, None, None
        inner_size = struct.unpack_from("<H", data, 4)[0]
        reply_cmd = struct.unpack_from("<H", data, 6)[0]
        payload = data[8:4 + inner_size - 4] if inner_size > 8 else b""
        return reply_cmd, payload, data

    # --- B0 handshake ---

    def b0_handshake(self):
        log("B0 handshake...")
        r = self.sock2_cmd(0x00B0, b"\x00" * 8)
        cmd, payload, _ = self.parse_sock2_reply(r)
        if cmd == 0x00D0:
            log("  B0 OK, reply:", payload.hex() if payload else "(empty)")
            return True
        log("  B0 unexpected reply:", hex(cmd) if cmd else "None")
        return False

    # --- D9 read buffer B ---

    def d9_read_buffer(self):
        log("D9 read buffer B...")
        r = self.sock2_cmd(0x00D9)
        cmd, payload, _ = self.parse_sock2_reply(r)
        if cmd == 0x00C9:
            log("  D9 OK, %d bytes" % len(payload))
            if len(payload) >= 4:
                magic = struct.unpack_from("<I", payload, 0)[0]
                log("  magic: 0x%08X" % magic)
            return payload
        log("  D9 unexpected:", hex(cmd) if cmd else "None")
        return None

    # --- F5/F8 partition query ---

    def query_partitions(self, max_index=8):
        """Query file/partition entries via F5/F8.

        F5 entries are filesystem-level (NFC_java, OlympiaW, Saas.elf),
        not raw NAND partitions. Reply is 68-byte payload:
          [u32 idx][u32 start_block][u32 end_block][u32 size_or_offset]
          [u32 magic 0x5770A1A9][u32 flags][u32 0x34][u32 x]
          [name at payload+32, NUL-terminated]
        """
        log("Querying entries via F5/F8...")
        parts = []
        for i in range(max_index):
            payload = struct.pack("<I", i)
            r = self.sock2_cmd(0x00F5, payload)
            cmd, data, _ = self.parse_sock2_reply(r)
            if cmd is None:
                log("  F5(%d) no reply" % i)
                break
            if cmd == 0x00F8 and data and len(data) >= 12:
                idx = struct.unpack_from("<I", data, 0)[0]
                start = struct.unpack_from("<I", data, 4)[0]
                end = struct.unpack_from("<I", data, 8)[0]
                name = ""
                if len(data) >= 40:
                    name_bytes = data[32:]
                    nul = name_bytes.find(0)
                    if nul >= 0:
                        name = name_bytes[:nul].decode("ascii", errors="replace")
                parts.append((i, start, end, name))
                log("  %d: blocks 0x%04X - 0x%04X (%d blocks) %s" %
                    (i, start, end, end - start, name))
            elif cmd == 0x0015:
                log("  F5(%d) rejected (0x15) — no more entries" % i)
                break
            else:
                log("  F5(%d) reply cmd=0x%04X len=%d" %
                    (i, cmd or 0, len(data) if data else 0))
        return parts

    # --- EE erase block(s) ---
    # EE erases flash blocks and flushes pending write data.
    # 36-byte payload (from pcap analysis):
    #   Bulk erase (1 block):  block | 0x00010000 | 0*5 | 3 | 1
    #   Wipe (N blocks):       block | 0x00800000 | 0*5 | 1 | 0x80
    #   Write-phase first EE:  block | 0x10000 | 0 | checksum | size | 0x104 | ... | 2 | 1
    # Reply on success: 0xDE with payload 01 00 00 00.
    # Flag 0x40030D30 set to 1 on success.

    def ee_erase(self, block, num_blocks=1):
        payload = struct.pack("<I", block)
        payload += struct.pack("<I", num_blocks * 0x10000)
        payload += b"\x00" * 20  # 5 zero u32s
        payload += struct.pack("<I", 3)  # mode=3 (bulk erase)
        payload += struct.pack("<I", num_blocks)
        r = self.sock2_cmd(0x00EE, payload, timeout=15000)
        cmd, data, _ = self.parse_sock2_reply(r)
        if cmd == 0x00DE:
            return True
        log("  EE reply: 0x%04X" % (cmd or 0))
        return False

    # --- FD data write ---
    # FD sets write target: [0x40030D18]=block, [0x40030D1C]=0, [0x40030D20]=0,
    # [0x40030D28]=page_size. Then appends data to buffer at 0x40072CC0.
    # Payload: +0=block(4), +4=padding(4), +8..=data (up to 16368 bytes)

    def fd_write(self, block, data_chunk):
        payload = struct.pack("<I", block) + b"\x00" * 4 + data_chunk
        r = self.sock2_cmd(0x00FD, payload, timeout=10000)
        cmd, data, _ = self.parse_sock2_reply(r)
        if cmd == 0x00DF:
            return True
        if cmd is not None:
            log("  FD reply: 0x%04X (expected 0xDF)" % cmd)
        return cmd is not None

    # --- C0 commit ---

    def c0_commit(self):
        log("C0 commit (0x40C0)...")
        r = self.sock2_cmd(0x40C0)
        cmd, data, _ = self.parse_sock2_reply(r)
        if cmd == 0x0006:
            log("  C0 commit OK")
            return True
        log("  C0 reply: 0x%04X" % (cmd or 0))
        return False

    # --- EF execute (GPIO reset) ---

    def ef_execute(self):
        log("EF execute (0x80EF)...")
        r = self.sock2_cmd(0x80EF)
        cmd, data, _ = self.parse_sock2_reply(r)
        if cmd == 0x00C7:
            log("  EF ack received — device will reset")
            return True
        log("  EF reply: 0x%04X" % (cmd or 0))
        return cmd is not None

    # --- High-level: flash a file ---

    def flash_image(self, image_data, start_block, dry_run=False):
        total = len(image_data)
        num_blocks = (total + BLOCK_SIZE - 1) // BLOCK_SIZE
        log("Flashing %d bytes (%d blocks) starting at block 0x%04X" %
            (total, num_blocks, start_block))

        if dry_run:
            log("DRY RUN — not writing anything")
            return True

        for bi in range(num_blocks):
            block = start_block + bi
            block_data = image_data[bi * BLOCK_SIZE:(bi + 1) * BLOCK_SIZE]
            if len(block_data) < BLOCK_SIZE:
                block_data += b"\xFF" * (BLOCK_SIZE - len(block_data))

            log("  Block 0x%04X (%d/%d)..." % (block, bi + 1, num_blocks))

            if not self.ee_erase(block):
                log("  ERROR: EE erase failed for block 0x%04X" % block)
                return False

            offset = 0
            while offset < BLOCK_SIZE:
                chunk = block_data[offset:offset + FD_CHUNK]
                if not self.fd_write(block, chunk):
                    log("  ERROR: FD failed at block 0x%04X offset 0x%X" %
                        (block, offset))
                    return False
                offset += len(chunk)

        log("All blocks written, committing...")
        if not self.c0_commit():
            log("ERROR: C0 commit failed")
            return False

        log("Commit OK. Sending EF reset...")
        self.ef_execute()
        log("Done. Device should reboot.")
        return True


def main():
    parser = argparse.ArgumentParser(
        description="Flash data to BB 9900 via LDRAppend sock-2")
    parser.add_argument("input", nargs="?", help="Binary file to flash")
    parser.add_argument("--start-block", default="0x0179",
                        help="Starting block number (hex, default 0x0179)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Parse and validate but don't write")
    parser.add_argument("--query-partitions", action="store_true",
                        help="Query partition table and exit")
    parser.add_argument("--read-buffer-b", action="store_true",
                        help="Read buffer B (D9) and exit")
    args = parser.parse_args()

    dev = usb.core.find(idVendor=0x0fca, idProduct=0x8001)
    if not dev:
        log("ERROR: no 0fca:8001 RAMLoader device found")
        log("Use ramload_fix.py first to get from BootROM to RAMLoader")
        return 1

    log("Found 0fca:8001 at bus %d addr %d" % (dev.bus, dev.address))
    try:
        if dev.is_kernel_driver_active(0):
            dev.detach_kernel_driver(0)
    except Exception:
        pass
    usb.util.claim_interface(dev, 0)

    ldr = LDRFlash(dev)

    # NOTE: B0 alone may NOT be enough to establish the sock-2 response
    # path. The working flow in ramload_fix.py replays the full 47-frame
    # pcap preamble (frames 10228..10542) before any command. If B0 alone
    # doesn't get replies to D9/F5, import the preamble replay from
    # ramload_fix.py's rl_flash module.
    if not ldr.b0_handshake():
        log("ERROR: B0 handshake failed")
        return 1

    if args.read_buffer_b:
        buf = ldr.d9_read_buffer()
        if buf:
            log("Buffer B (%d bytes):" % len(buf))
            for i in range(0, min(len(buf), 256), 16):
                log("  %04X: %s" % (i, buf[i:i+16].hex()))
        return 0

    if args.query_partitions:
        parts = ldr.query_partitions()
        if parts:
            log("\nFile/partition entries:")
            for idx, start, end, name in parts:
                log("  %d: 0x%04X - 0x%04X (%d blocks, ~%.1f MB) %s" %
                    (idx, start, end, end - start,
                     (end - start) * BLOCK_SIZE / (1024 * 1024), name))
        return 0

    if not args.input:
        parser.print_help()
        return 1

    start_block = int(args.start_block, 0)
    image_data = open(args.input, "rb").read()
    log("Image: %s (%d bytes)" % (args.input, len(image_data)))

    buf = ldr.d9_read_buffer()
    parts = ldr.query_partitions()

    if not ldr.flash_image(image_data, start_block, dry_run=args.dry_run):
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
