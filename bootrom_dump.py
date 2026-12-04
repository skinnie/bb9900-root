#!/usr/bin/env python3
"""
BB 9900 BootROM memory dumper via command 0x0B buffer leak.

From NOTES.md:
  Command 0x0B mode=0x00 leaks adjacent memory in its response.
  With 4-byte payload: response has 2 extra leaked bytes ("Bo" from "BootLoader" string).
  Larger payloads should leak more bytes.

BootROM CFP protocol:
  [type u16 LE=0] [size u16 LE=len(data)+8] [cmd u8] [mode u8] [pktId u16 LE] [data]

Entry: battery-out + USB replug → PID 0x0001 (device stays in BootROM).
"""

import struct
import sys
import time
import usb.core
import usb.util

VENDOR_ID  = 0x0FCA
PID_BOOTROM = 0x0001
PID_OS      = 0x8004

EP_OUT = 0x02
EP_IN  = 0x82
TIMEOUT = 3000


class BootROMConnection:
    def __init__(self):
        self.dev = usb.core.find(idVendor=VENDOR_ID, idProduct=PID_BOOTROM)
        if self.dev is None:
            # Also check PID_OS in case device didn't enter BootROM
            dev_os = usb.core.find(idVendor=VENDOR_ID, idProduct=PID_OS)
            if dev_os:
                raise RuntimeError(
                    f"Device found but in OS mode (PID {PID_OS:#06x}). "
                    "Battery-out + USB replug to enter BootROM (PID 0x0001).")
            raise RuntimeError("BB 9900 not found on USB.")
        self.pktnum = 0
        self.mode = 0

    def claim(self):
        try:
            if self.dev.is_kernel_driver_active(0):
                self.dev.detach_kernel_driver(0)
        except Exception:
            pass
        self.dev.set_configuration()
        usb.util.claim_interface(self.dev, 0)

    def release(self):
        try:
            usb.util.release_interface(self.dev, 0)
        except Exception:
            pass

    def drain(self, timeout=200):
        while True:
            try:
                self.dev.read(EP_IN, 4096, timeout=timeout)
            except usb.core.USBTimeoutError:
                break

    def send(self, cmd, data=b''):
        pkt = struct.pack('<HH BB H',
            0,                      # type = 0
            len(data) + 8,          # total size
            cmd,                    # command
            self.mode & 0xFF,       # mode
            self.pktnum)            # packet ID
        pkt += data
        self.dev.write(EP_OUT, pkt, timeout=TIMEOUT)

    def recv(self, timeout=TIMEOUT):
        try:
            data = bytes(self.dev.read(EP_IN, 4096, timeout=timeout))
        except usb.core.USBTimeoutError:
            return None, None, b''
        except usb.core.USBError as e:
            return None, None, b''
        if len(data) < 8:
            return None, None, data
        cmd = data[4]
        mode = data[5]
        self.mode = mode
        payload = data[8:] if len(data) > 8 else b''
        return cmd, mode, payload

    def exchange(self, cmd, data=b''):
        self.send(cmd, data)
        self.pktnum = (self.pktnum + 1) & 0xFFFF
        return self.recv()


def set_mode_bootloader(conn):
    """Enter BootLoader mode (0x07 → 0x08)."""
    name = b'RIM-BootLoader\x00\x00'
    data = name[:16] + b'\x01'
    rcmd, rmode, payload = conn.exchange(0x07, data)
    if rcmd == 0x08:
        print(f"  SetMode OK: mode={rmode}, payload={payload.hex()}")
        return True
    elif rcmd == 0x09:
        print(f"  SetMode REJECTED: mode={rmode}")
        return False
    else:
        print(f"  SetMode unexpected: cmd={rcmd}, mode={rmode}")
        return False


def get_password_info(conn):
    """Check password state (0x0A → 0x10/0x13)."""
    rcmd, rmode, payload = conn.exchange(0x0A)
    if rcmd == 0x10:
        print(f"  PasswordInfo: {payload.hex()}")
        # Expect 0x13 (ReadyForDataTransfer) next
        rcmd2, rmode2, payload2 = conn.recv(timeout=2000)
        if rcmd2 == 0x13:
            print(f"  ReadyForDataTransfer!")
            return True
    print(f"  PasswordInfo: cmd={rcmd}, payload={payload.hex() if payload else ''}")
    return False


def probe_leak(conn, payload_size):
    """
    Send command 0x0B mode=0 with given payload size.
    Returns the leaked bytes (beyond the echo + 2-byte status prefix).
    """
    payload = b'\x00' * payload_size
    rcmd, rmode, resp_data = conn.exchange(0x0B, payload)
    if rcmd is None:
        return None
    # Response format: [status 2 bytes] [echoed data?] [leaked bytes]
    return rcmd, resp_data


def dump_buffer_leak(conn, max_payload=2000):
    """
    Progressively increase payload size to leak more memory.
    Max packet size in BootLoader mode is 2044 bytes.
    """
    print("\n=== Buffer Leak Dump ===")
    print(f"Max payload: {max_payload} bytes")

    baseline_rcmd, baseline_data = probe_leak(conn, 0)
    if baseline_rcmd is None:
        print("  No response to 0x0B command")
        return
    print(f"  Baseline (0 bytes): cmd=0x{baseline_rcmd:02X}, data={baseline_data.hex()}")

    all_leaked = bytearray()
    prev_resp_len = len(baseline_data)

    # Try increasing payload sizes
    for size in [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 1500, 1900]:
        if size > max_payload:
            break
        result = probe_leak(conn, size)
        if result is None:
            print(f"  Payload {size}: NO RESPONSE (endpoint may be crashed)")
            break
        rcmd, data = result
        # The first 2 bytes are always status (01 00 = OK)
        # Bytes after that may include echoed payload + leaked data
        extra = len(data) - 2  # bytes beyond the 2-byte status
        leaked = max(0, extra - size)  # bytes beyond what we sent

        print(f"  Payload {size:4d}: resp_len={len(data):4d}, extra={extra:4d}, leaked={leaked:3d}")

        if data and len(data) > 2:
            # Show the last 32 bytes (most likely to be leaked)
            tail = data[-min(32, len(data)):]
            printable = ''.join(chr(b) if 32 <= b < 127 else '.' for b in tail)
            print(f"    Tail: {tail.hex()}")
            print(f"    ASCII: {printable}")

        if leaked > len(all_leaked):
            # New leaked bytes = data beyond (status + echoed payload)
            new_start = 2 + size
            if new_start < len(data):
                new_bytes = data[new_start:]
                all_leaked = bytearray(data[2+size:])  # everything after echo

    if all_leaked:
        print(f"\n=== Total leaked memory: {len(all_leaked)} bytes ===")
        # Hex dump
        for off in range(0, len(all_leaked), 16):
            chunk = all_leaked[off:off+16]
            hexstr = ' '.join(f'{b:02x}' for b in chunk)
            asciistr = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            print(f"  {off:04X}: {hexstr:<48s}  {asciistr}")


def deep_scan(conn, start=0x20, end=0xFF):
    """
    Scan BootROM commands 0x20-0xFF (not yet tested per NOTES.md).
    Sends each command with empty payload and records responses.
    """
    print(f"\n=== BootROM Deep Scan: commands 0x{start:02X}-0x{end:02X} ===")
    results = []

    for cmd in range(start, end + 1):
        # Re-enter BootLoader mode if needed (some commands may change state)
        try:
            rcmd, rmode, payload = conn.exchange(cmd, b'')
        except usb.core.USBError as e:
            print(f"  0x{cmd:02X}: USB ERROR ({e})")
            # Try to recover
            try:
                conn.drain(500)
            except Exception:
                pass
            results.append((cmd, 'ERROR', str(e)))
            continue

        if rcmd is None:
            results.append((cmd, 'TIMEOUT', ''))
        else:
            resp_hex = payload.hex() if payload else ''
            results.append((cmd, f'0x{rcmd:02X}', resp_hex))
            if rcmd not in (None,):
                print(f"  0x{cmd:02X} → 0x{rcmd:02X}  payload: {resp_hex[:60]}{'...' if len(resp_hex)>60 else ''}")

    # Summary
    print(f"\n=== Scan Summary ===")
    responding = [(c, r, p) for c, r, p in results if r not in ('TIMEOUT', 'ERROR')]
    timeouts = [(c, r, p) for c, r, p in results if r == 'TIMEOUT']
    errors = [(c, r, p) for c, r, p in results if r == 'ERROR']
    print(f"  Responding: {len(responding)}")
    print(f"  Timeouts: {len(timeouts)}")
    print(f"  Errors: {len(errors)}")
    if responding:
        print("\n  Responding commands:")
        for cmd, rcmd, payload in responding:
            print(f"    0x{cmd:02X} → {rcmd}  {payload[:40]}")
    if errors:
        print("\n  Error commands (may crash endpoint):")
        for cmd, _, err in errors:
            print(f"    0x{cmd:02X}: {err}")

    return results


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 bootrom_dump.py <command>")
        print("  leak     — buffer leak memory dump via 0x0B")
        print("  scan     — deep scan commands 0x20-0xFF")
        print("  both     — run both")
        print("")
        print("Device must be in BootROM mode (PID 0x0001):")
        print("  1. Remove battery")
        print("  2. Hold volume-down (or just replug USB)")
        print("  3. Insert battery while USB connected")
        return

    cmd = sys.argv[1]

    print("BB 9900 BootROM Tool")
    print("Looking for device (PID 0x0001)...")

    conn = BootROMConnection()
    conn.claim()
    conn.drain()

    print("Device found in BootROM mode!")
    print("\nSetting BootLoader mode...")
    if not set_mode_bootloader(conn):
        print("Failed to set BootLoader mode")
        conn.release()
        return

    print("Checking password...")
    if not get_password_info(conn):
        print("Password check failed (device may require a password)")
        conn.release()
        return

    print("BootROM ready!")

    if cmd in ('leak', 'both'):
        dump_buffer_leak(conn)

    if cmd in ('scan', 'both'):
        deep_scan(conn)

    conn.release()
    print("\nDone.")


if __name__ == '__main__':
    main()
