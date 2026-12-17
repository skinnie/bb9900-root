#!/usr/bin/env python3
"""
BB 9900 Qualcomm DMSS Download Protocol (dload) tool.

Communicates with the Bold 9900 bootloader in download mode via USB.
USB VID:PID = 05C6:9008 (Qualcomm HS-USB QDLoader 9008).

Usage:
    sudo python3 dload_tool.py unlock
    sudo python3 dload_tool.py nand_read  <hex_addr> <hex_len> [outfile]
    sudo python3 dload_tool.py nand_write <hex_addr> <hex_data>
    sudo python3 dload_tool.py patch_codesign
    sudo python3 dload_tool.py verify_codesign
    sudo python3 dload_tool.py reset
    sudo python3 dload_tool.py info

Requires: pyusb  (pip install pyusb)
"""

import sys
import struct
import argparse


# --- CRC-16 (DMSS variant: CRC-CCITT, poly 0x1189, init 0xFFFF) ---

CRC_TABLE = []
def _init_crc():
    for i in range(256):
        crc = i
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ 0x8408  # bit-reversed 0x1021
            else:
                crc >>= 1
        CRC_TABLE.append(crc & 0xFFFF)
_init_crc()

def crc16(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc = (crc >> 8) ^ CRC_TABLE[(crc ^ b) & 0xFF]
    return crc ^ 0xFFFF


# --- HDLC framing ---

HDLC_FLAG = 0x7E
HDLC_ESC  = 0x7D
HDLC_XOR  = 0x20

def hdlc_encode(payload: bytes) -> bytes:
    """Wrap payload with CRC-16 and HDLC framing."""
    crc = crc16(payload)
    raw = payload + struct.pack('<H', crc)
    out = bytearray([HDLC_FLAG])
    for b in raw:
        if b == HDLC_FLAG or b == HDLC_ESC:
            out.append(HDLC_ESC)
            out.append(b ^ HDLC_XOR)
        else:
            out.append(b)
    out.append(HDLC_FLAG)
    return bytes(out)

def hdlc_decode(frame: bytes) -> bytes:
    """Strip HDLC framing and verify CRC-16. Returns payload (no CRC)."""
    if frame[0] == HDLC_FLAG:
        frame = frame[1:]
    if frame and frame[-1] == HDLC_FLAG:
        frame = frame[:-1]
    raw = bytearray()
    esc = False
    for b in frame:
        if esc:
            raw.append(b ^ HDLC_XOR)
            esc = False
        elif b == HDLC_ESC:
            esc = True
        elif b == HDLC_FLAG:
            break
        else:
            raw.append(b)
    if len(raw) < 3:
        raise ValueError(f"HDLC frame too short ({len(raw)} bytes)")
    payload = bytes(raw[:-2])
    rx_crc = struct.unpack('<H', raw[-2:])[0]
    calc_crc = crc16(payload)
    if rx_crc != calc_crc:
        raise ValueError(f"CRC mismatch: got 0x{rx_crc:04x}, expected 0x{calc_crc:04x}")
    return payload


# --- Dload commands ---

CMD_WRITE       = 0x01
CMD_ERASE       = 0x04
CMD_GO          = 0x05
CMD_NOP         = 0x06
CMD_PARAM       = 0x07
CMD_RESET       = 0x0A
CMD_UNLOCK      = 0x0B
CMD_DONE        = 0x0E
CMD_WRITE_EXT   = 0x0F
CMD_PARTITION   = 0x10
CMD_NAND_READ   = 0x12
CMD_NAND_WRITE  = 0x14
CMD_RIM_CUSTOM  = 0x3A

# Response codes
RSP_ACK         = 0x02
RSP_NAK         = 0x03
RSP_PARAM       = 0x08
RSP_LOG         = 0x09

UNLOCK_PASSWORD = b'\xFF' * 8

# Ce_CodeSigning_verify patch targets (ARM mode)
CODESIGN_VA     = 0x401ADCB4
CODESIGN_FOFF   = 0x001ADCC8  # file offset in .sfi
CODESIGN_ORIG   = bytes.fromhex('ff4f2de95ddf4de2')  # PUSH + SUB SP
CODESIGN_PATCH  = bytes.fromhex('0100a0e31eff2fe1')  # MOV R0,#1; BX LR

# All 4 rejection returns: MOV R0,#0 → MOV R0,#1
REJECT_PATCHES = [
    (0x401AE04C, b'\x00\x00\xa0\xe3', b'\x01\x00\xa0\xe3'),
    (0x401AE0DC, b'\x00\x00\xa0\xe3', b'\x01\x00\xa0\xe3'),
    (0x401AE128, b'\x00\x00\xa0\xe3', b'\x01\x00\xa0\xe3'),
    (0x401AE1F4, b'\x00\x00\xa0\xe3', b'\x01\x00\xa0\xe3'),
]


class DloadDevice:
    """USB interface to a Qualcomm dload device."""

    VID = 0x05C6
    PID = 0x9008
    TIMEOUT = 5000  # ms

    def __init__(self):
        self.dev = None
        self.ep_in = None
        self.ep_out = None

    def open(self, wait=True, timeout=60):
        import usb.core
        import usb.util
        import time
        self.dev = usb.core.find(idVendor=self.VID, idProduct=self.PID)
        if self.dev is None and wait:
            print(f"Waiting for {self.VID:04x}:{self.PID:04x} (Qualcomm dload)...")
            print("Now: remove battery → plug USB → hold trackpad → insert battery")
            print(f"Will wait up to {timeout}s. Press Ctrl+C to abort.")
            deadline = time.time() + timeout
            while self.dev is None and time.time() < deadline:
                time.sleep(1)
                remaining = int(deadline - time.time())
                self.dev = usb.core.find(idVendor=self.VID, idProduct=self.PID)
                if self.dev is None:
                    print(f"  ... waiting ({remaining}s left)", end='\r', flush=True)
            print()
        if self.dev is None:
            raise RuntimeError(
                f"Device {self.VID:04x}:{self.PID:04x} not found after {timeout}s.\n"
                "Try a different key combo (trackpad+vol-down, or power button)."
            )
        self.dev.set_configuration()
        cfg = self.dev.get_active_configuration()
        intf = cfg[(0, 0)]
        import usb.util as uu
        self.ep_out = uu.find_descriptor(intf, custom_match=lambda e: uu.endpoint_direction(e.bEndpointAddress) == uu.ENDPOINT_OUT)
        self.ep_in = uu.find_descriptor(intf, custom_match=lambda e: uu.endpoint_direction(e.bEndpointAddress) == uu.ENDPOINT_IN)
        if not self.ep_out or not self.ep_in:
            raise RuntimeError("Could not find USB bulk endpoints")
        print(f"Connected to {self.VID:04x}:{self.PID:04x}")

    def send(self, payload: bytes):
        frame = hdlc_encode(payload)
        self.ep_out.write(frame, self.TIMEOUT)

    def recv(self, size=4096) -> bytes:
        raw = self.ep_in.read(size, self.TIMEOUT)
        return hdlc_decode(bytes(raw))

    def cmd(self, payload: bytes) -> bytes:
        self.send(payload)
        return self.recv()

    def close(self):
        if self.dev:
            import usb.util
            usb.util.dispose_resources(self.dev)


class DloadProtocol:
    """High-level dload commands."""

    def __init__(self, dev: DloadDevice):
        self.dev = dev

    def nop(self) -> bool:
        resp = self.dev.cmd(bytes([CMD_NOP]))
        return resp[0] == RSP_ACK

    def unlock(self) -> bool:
        payload = bytes([CMD_UNLOCK]) + UNLOCK_PASSWORD
        resp = self.dev.cmd(payload)
        if resp[0] == RSP_ACK:
            print("UNLOCK: success (device is now unlocked)")
            return True
        print(f"UNLOCK: failed (response: {resp.hex()})")
        return False

    def param_request(self) -> bytes:
        resp = self.dev.cmd(bytes([CMD_PARAM]))
        if resp[0] == RSP_PARAM:
            print(f"PARAM response: {resp.hex()}")
        return resp

    def nand_read(self, addr: int, length: int) -> bytes:
        """Read from memory-mapped NAND address. Address is big-endian in packet."""
        payload = struct.pack('>BIH', CMD_NAND_READ, addr, length)
        resp = self.dev.cmd(payload)
        if resp[0] == RSP_ACK:
            # Response: ACK + addr(4 BE) + len(2 BE) + data
            hdr_size = 1 + 4 + 2
            return resp[hdr_size:]
        elif resp[0] == RSP_NAK:
            reason = resp[1] if len(resp) > 1 else 0xFF
            reasons = {
                0x0A: "NAND not ready or invalid state",
                0x0B: "address outside valid partition range",
                0x0D: "device locked (unlock first)",
            }
            msg = reasons.get(reason, f"unknown (0x{reason:02x})")
            raise RuntimeError(f"NAND_READ NAK: {msg}")
        raise RuntimeError(f"Unexpected response: {resp.hex()}")

    def nand_write(self, addr: int, write_data: bytes, flag: int = 0, src_addr: int = 0) -> bool:
        """Write data to NAND at addr. Requires unlock + state[3]==2."""
        payload = struct.pack('>BBH', CMD_NAND_WRITE, flag, src_addr)
        payload += struct.pack('>I', addr)
        payload += struct.pack('>I', len(write_data))
        payload += write_data
        resp = self.dev.cmd(payload)
        if resp[0] == RSP_ACK:
            print(f"NAND_WRITE: success ({len(write_data)} bytes at 0x{addr:08x})")
            return True
        elif resp[0] == RSP_NAK:
            reason = resp[1] if len(resp) > 1 else 0xFF
            reasons = {
                0x0A: "NAND not ready, invalid state, or state[3]!=2",
                0x0B: "address outside valid partition range",
                0x0D: "device locked (unlock first)",
            }
            msg = reasons.get(reason, f"unknown (0x{reason:02x})")
            raise RuntimeError(f"NAND_WRITE NAK: {msg}")
        raise RuntimeError(f"Unexpected response: {resp.hex()}")

    def reset(self) -> bool:
        payload = bytes([CMD_RESET])
        try:
            resp = self.dev.cmd(payload)
            return resp[0] == RSP_ACK
        except Exception:
            # Device may disconnect before we get a response
            print("RESET sent (device may have disconnected)")
            return True

    def read_codesign_entry(self) -> bytes:
        """Read the first 8 bytes of Ce_CodeSigning_verify."""
        return self.nand_read(CODESIGN_VA, 8)

    def verify_codesign(self) -> str:
        """Check if Ce_CodeSigning_verify is original or patched."""
        entry = self.read_codesign_entry()
        if entry == CODESIGN_ORIG:
            return "ORIGINAL (code signing enforced)"
        elif entry == CODESIGN_PATCH:
            return "PATCHED (code signing bypassed!)"
        else:
            return f"UNKNOWN ({entry.hex()})"

    def patch_codesign(self) -> bool:
        """
        Patch Ce_CodeSigning_verify to always return 1 (success).

        Replaces:  PUSH {r0-r3,r4-fp,lr}; SUB SP,SP,#0x174
        With:      MOV R0, #1; BX LR

        This makes ALL module types pass code signing verification,
        enabling unsigned apps to access the 2278 signature-gated APIs.
        """
        print("Reading Ce_CodeSigning_verify entry...")
        entry = self.read_codesign_entry()

        if entry == CODESIGN_PATCH:
            print("Already patched!")
            return True

        if entry != CODESIGN_ORIG:
            print(f"WARNING: unexpected bytes at entry: {entry.hex()}")
            print(f"Expected: {CODESIGN_ORIG.hex()}")
            resp = input("Continue anyway? [y/N] ")
            if resp.lower() != 'y':
                return False

        print(f"Patching at VA 0x{CODESIGN_VA:08x}...")
        print(f"  Original: {CODESIGN_ORIG.hex()} (PUSH + SUB SP)")
        print(f"  Patched:  {CODESIGN_PATCH.hex()} (MOV R0,#1; BX LR)")

        self.nand_write(CODESIGN_VA, CODESIGN_PATCH)

        # Verify
        verify = self.read_codesign_entry()
        if verify == CODESIGN_PATCH:
            print("PATCH VERIFIED: Ce_CodeSigning_verify now always returns 1")
            return True
        else:
            print(f"VERIFY FAILED: read back {verify.hex()}")
            return False


def cmd_unlock(proto):
    proto.unlock()

def cmd_nand_read(proto, addr_hex, len_hex, outfile=None):
    addr = int(addr_hex, 16)
    length = int(len_hex, 16)
    print(f"Reading 0x{length:x} bytes from 0x{addr:08x}...")
    result = bytearray()
    chunk_size = 0x200  # 512 bytes per read
    remaining = length
    cur = addr
    while remaining > 0:
        n = min(chunk_size, remaining)
        chunk = proto.nand_read(cur, n)
        result.extend(chunk)
        cur += n
        remaining -= n
        if remaining > 0:
            print(f"  ... {len(result)}/{length} bytes", end='\r')
    print(f"Read {len(result)} bytes")
    if outfile:
        with open(outfile, 'wb') as f:
            f.write(result)
        print(f"Saved to {outfile}")
    else:
        # Hex dump
        for i in range(0, len(result), 16):
            line = result[i:i+16]
            hexs = ' '.join(f'{b:02x}' for b in line)
            asci = ''.join(chr(b) if 32 <= b < 127 else '.' for b in line)
            print(f"  {addr+i:08x}: {hexs:<48s} {asci}")

def cmd_nand_write(proto, addr_hex, data_hex):
    addr = int(addr_hex, 16)
    write_data = bytes.fromhex(data_hex)
    proto.nand_write(addr, write_data)

def cmd_patch(proto):
    proto.patch_codesign()

def cmd_verify(proto):
    status = proto.verify_codesign()
    print(f"Ce_CodeSigning_verify status: {status}")

def cmd_reset(proto):
    proto.reset()

def cmd_info(proto):
    print("Sending NOP...")
    if proto.nop():
        print("NOP: ACK (device responsive)")
    else:
        print("NOP: unexpected response")
    print("Requesting parameters...")
    proto.param_request()


def cmd_dump_sbl(proto, outdir='.'):
    """Dump SBL region from NAND for analysis."""
    import os
    os.makedirs(outdir, exist_ok=True)

    # Read first 256 bytes at address 0 to find MIBIB / partition table
    print("=== Probing NAND address ranges ===")
    probes = [
        (0x00000000, 0x100, "nand_0x00000000.bin", "NAND base / MIBIB"),
        (0x40000000, 0x100, "nand_0x40000000.bin", "AMSS base (verify mapping)"),
        (0x40000150, 0x20,  None,                   "AMSS entry point (ARM vectors)"),
    ]
    for addr, size, fname, desc in probes:
        try:
            data = proto.nand_read(addr, min(size, 0x200))
            print(f"  0x{addr:08X} ({desc}): OK, {len(data)} bytes")
            print(f"    First 16: {data[:16].hex()}")
            if fname:
                path = os.path.join(outdir, fname)
                with open(path, 'wb') as f:
                    f.write(data)
                print(f"    Saved: {path}")
        except RuntimeError as e:
            print(f"  0x{addr:08X} ({desc}): FAILED — {e}")

    # Dump first 1 MB from NAND base (should contain SBL)
    print("\n=== Dumping first 1 MB from NAND base ===")
    try:
        result = bytearray()
        total = 0x100000  # 1 MB
        chunk = 0x200
        for off in range(0, total, chunk):
            data = proto.nand_read(off, chunk)
            result.extend(data)
            if off % 0x10000 == 0:
                print(f"  {off:#x}/{total:#x} ({100*off//total}%)")
        path = os.path.join(outdir, "sbl_dump_1mb.bin")
        with open(path, 'wb') as f:
            f.write(result)
        print(f"  Saved {len(result)} bytes to {path}")
    except RuntimeError as e:
        print(f"  Dump stopped at offset 0x{off:X}: {e}")
        if result:
            path = os.path.join(outdir, "sbl_dump_partial.bin")
            with open(path, 'wb') as f:
                f.write(result)
            print(f"  Partial dump saved: {path} ({len(result)} bytes)")


def cmd_flip_test(proto):
    """1-byte flip test: change AMSS version string, see if SBL catches it."""
    # Version string "5.1.0.705" at SFI offset 0x2A8 → VA 0x400002A8
    test_va = 0x400002A8
    print(f"Reading AMSS version string at VA 0x{test_va:08X}...")
    orig = proto.nand_read(test_va, 16)
    print(f"  Original: {orig.hex()}")
    try:
        print(f"  As text:  {orig.decode('ascii', errors='replace')}")
    except Exception:
        pass

    # Flip last digit: '5' (0x35) → '6' (0x36)
    flipped = bytearray(orig)
    flip_offset = None
    for i, b in enumerate(flipped):
        if b == 0x35:  # '5'
            flip_offset = i
            flipped[i] = 0x36  # '6'
            break

    if flip_offset is None:
        print("  Could not find '5' byte to flip. Manual test needed.")
        return

    print(f"  Flipping byte {flip_offset}: 0x35→0x36 ('5'→'6')")
    print(f"  Flipped: {bytes(flipped).hex()}")
    print()
    print("This will write 1 modified byte to NAND.")
    print("If the device boots after reset → SBL doesn't check this region.")
    print("If App Error 200 → SBL verifies the full image.")
    print()
    resp = input("Write flipped byte and reset? [y/N] ")
    if resp.lower() != 'y':
        print("Aborted. Original bytes untouched.")
        return

    # Write just the flipped byte
    proto.nand_write(test_va + flip_offset, bytes([0x36]))
    verify = proto.nand_read(test_va, 16)
    print(f"  Verify: {verify.hex()}")

    resp2 = input("Reset device now? [y/N] ")
    if resp2.lower() == 'y':
        proto.reset()
        print("Device resetting. Watch dmesg for boot result.")
        print("If App Error 200, re-enter dload mode and restore:")
        print(f"  sudo python3 dload_tool.py unlock")
        print(f"  sudo python3 dload_tool.py nand_write 0x{test_va + flip_offset:08X} 35")
        print(f"  sudo python3 dload_tool.py reset")


def main():
    parser = argparse.ArgumentParser(description='BB 9900 dload protocol tool')
    sub = parser.add_subparsers(dest='command')

    sub.add_parser('unlock', help='Unlock device (password FF*8)')
    sub.add_parser('info', help='Query device parameters')
    sub.add_parser('reset', help='Reset device')
    sub.add_parser('patch_codesign', help='Patch Ce_CodeSigning_verify to bypass code signing')
    sub.add_parser('verify_codesign', help='Check if code signing patch is applied')

    p_read = sub.add_parser('nand_read', help='Read from NAND')
    p_read.add_argument('addr', help='Hex address (e.g. 0x401ADCB4)')
    p_read.add_argument('length', help='Hex length (e.g. 0x100)')
    p_read.add_argument('outfile', nargs='?', help='Output file (optional)')

    p_write = sub.add_parser('nand_write', help='Write to NAND')
    p_write.add_argument('addr', help='Hex address')
    p_write.add_argument('data', help='Hex data string')

    p_sbl = sub.add_parser('dump_sbl', help='Dump SBL region from NAND')
    p_sbl.add_argument('outdir', nargs='?', default='.', help='Output directory')

    sub.add_parser('flip_test', help='1-byte flip test on AMSS version string')

    # Also support: dload_tool.py test (offline CRC/HDLC test, no USB)
    sub.add_parser('test', help='Offline self-test (no USB needed)')

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return

    if args.command == 'test':
        run_selftest()
        return

    dev = DloadDevice()
    dev.open()
    proto = DloadProtocol(dev)

    try:
        if args.command == 'unlock':
            cmd_unlock(proto)
        elif args.command == 'info':
            cmd_info(proto)
        elif args.command == 'reset':
            cmd_reset(proto)
        elif args.command == 'patch_codesign':
            cmd_patch(proto)
        elif args.command == 'verify_codesign':
            cmd_verify(proto)
        elif args.command == 'nand_read':
            cmd_nand_read(proto, args.addr, args.length, args.outfile)
        elif args.command == 'nand_write':
            cmd_nand_write(proto, args.addr, args.data)
        elif args.command == 'dump_sbl':
            cmd_dump_sbl(proto, args.outdir)
        elif args.command == 'flip_test':
            cmd_flip_test(proto)
    finally:
        dev.close()


def run_selftest():
    """Verify CRC-16 and HDLC encode/decode without USB."""
    print("=== Self-test ===")

    # CRC-16 test: UNLOCK command
    unlock_payload = bytes([CMD_UNLOCK]) + UNLOCK_PASSWORD
    crc = crc16(unlock_payload)
    print(f"UNLOCK payload CRC: 0x{crc:04x}")

    # HDLC encode test
    frame = hdlc_encode(unlock_payload)
    print(f"UNLOCK HDLC frame ({len(frame)} bytes): {frame.hex()}")

    # 0xFF doesn't need escaping (only 0x7E and 0x7D do)
    assert frame[0] == 0x7E and frame[-1] == 0x7E, "frame delimiters"

    # Round-trip
    decoded = hdlc_decode(frame)
    assert decoded == unlock_payload, "round-trip failed"
    print("HDLC round-trip: OK")

    # NAND_READ command for Ce_CodeSigning_verify
    nand_read_payload = struct.pack('>BIH', CMD_NAND_READ, CODESIGN_VA, 8)
    frame = hdlc_encode(nand_read_payload)
    print(f"\nNAND_READ(0x{CODESIGN_VA:08x}, 8) frame: {frame.hex()}")

    # Show patch details
    print(f"\n=== Patch details ===")
    print(f"Target: Ce_CodeSigning_verify @ VA 0x{CODESIGN_VA:08x}")
    print(f"File offset: 0x{CODESIGN_FOFF:08x}")
    print(f"Original bytes: {CODESIGN_ORIG.hex()}")
    print(f"  PUSH {{r0-r3,r4-fp,lr}}")
    print(f"  SUB SP, SP, #0x174")
    print(f"Patch bytes: {CODESIGN_PATCH.hex()}")
    print(f"  MOV R0, #1")
    print(f"  BX LR")

    print(f"\nAlternate patches (rejection returns → MOV R0,#1):")
    for va, orig, patch in REJECT_PATCHES:
        print(f"  VA 0x{va:08x}: {orig.hex()} → {patch.hex()}")

    print("\nSelf-test PASSED")


if __name__ == '__main__':
    main()
