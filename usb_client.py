#!/usr/bin/env python3
"""
Host-side USB client for nvshack v16 command server.

The BB USBPort channel appears as a USB interface that we can talk to
via bulk transfers after the ExtProp + mode selection handshake.

Usage:
  python3 usb_client.py              # interactive mode
  python3 usb_client.py LS file:///store/
  python3 usb_client.py INFO
"""

import os
import struct
import sys
import time
import usb.core
import usb.util

EP_OUT = 0x02
EP_IN  = 0x82
VENDOR_ID  = 0x0FCA
PRODUCT_OS = 0x8004
TIMEOUT = 10000

seq_ctr = [0]

def next_seq():
    s = seq_ctr[0]
    seq_ctr[0] = (s + 1) & 0xFF
    return s

def build_ctrl(cmd, sock_num=0x00FF, payload=b''):
    s = next_seq()
    return struct.pack('<HHBHB', 0, 8 + len(payload), cmd, sock_num, s) + payload


class BBUSBClient:
    def __init__(self):
        self.dev = usb.core.find(idVendor=VENDOR_ID, idProduct=PRODUCT_OS)
        if not self.dev:
            raise RuntimeError("BB 9900 not found (0fca:8004)")
        self.sock = None

    def claim(self):
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
            except Exception:
                pass
        try:
            self.dev.set_configuration()
        except Exception:
            pass
        usb.util.claim_interface(self.dev, 0)

    def tx(self, data):
        self.dev.write(EP_OUT, data, timeout=TIMEOUT)

    def rx(self, timeout=TIMEOUT):
        try:
            return bytes(self.dev.read(EP_IN, 0x10000, timeout=timeout))
        except usb.core.USBTimeoutError:
            return None

    def handshake(self):
        """Barry attribute exchange + ExtProp."""
        # Echo
        self.tx(build_ctrl(1, 0x00FF, os.urandom(8)))
        for _ in range(5):
            r = self.rx(3000)
            if r and len(r) >= 8 and r[4] == 0x02:
                break

        # Attributes
        for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                              (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                              (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
            self.tx(build_ctrl(5, 0x00FF, struct.pack('<HH', bsize, atype)))
            for _ in range(5):
                r = self.rx(2000)
                if r is None or (len(r) >= 8 and r[4] == 6):
                    break

        # ExtProp
        self.tx(build_ctrl(0x1B, 0x00FF, struct.pack('<I', 1)))
        for _ in range(3):
            self.rx(2000)
        print("Handshake done", file=sys.stderr)

    def select_mode(self, name):
        """Select a USB mode (e.g., 'RIM_UsbSerData')."""
        payload = name.encode('ascii')[:16].ljust(16, b'\x00')
        self.tx(build_ctrl(7, 0x00FF, payload))
        for _ in range(8):
            r = self.rx(3000)
            if r is None:
                return None
            if len(r) >= 8 and r[4] == 0x08:
                self.sock = r[5] | (r[6] << 8) if len(r) > 6 else r[5]
                print(f"Mode '{name}' accepted, sock={self.sock}", file=sys.stderr)
                return self.sock
            if len(r) >= 8 and r[4] == 0x09:
                print(f"Mode '{name}' rejected", file=sys.stderr)
                return None
            # Auto-ack sequence
            if len(r) >= 8 and r[4] == 0x13:
                self.tx(build_ctrl(0x13, r[5] | (r[6]<<8) if len(r)>6 else r[5],
                                   r[8:12] if len(r) >= 12 else b'\x00'*4))
        return None

    def open_socket(self):
        """Open data socket."""
        if self.sock is None:
            return False
        self.tx(build_ctrl(0x0A, self.sock, struct.pack('<I', 0x00031000)))
        for _ in range(8):
            r = self.rx(3000)
            if r is None:
                return False
            if len(r) >= 8 and r[4] == 0x13:
                self.tx(build_ctrl(0x13, r[5] | (r[6]<<8) if len(r)>6 else r[5],
                                   r[8:12] if len(r) >= 12 else b'\x00'*4))
                continue
            if len(r) >= 8 and r[4] == 0x10:
                print("Socket opened", file=sys.stderr)
                return True
        return False

    def send_cmd(self, cmd):
        """Send a command string and receive the response."""
        data = cmd.encode('utf-8')
        # Length prefix (2 bytes LE)
        pkt = struct.pack('<H', len(data)) + data
        # Wrap in Barry socket framing
        frame = struct.pack('<HH', self.sock, len(pkt) + 4) + pkt
        self.tx(frame)

        # Read response
        while True:
            r = self.rx(TIMEOUT)
            if r is None:
                return "ERR:timeout"
            # Auto-ack sequence packets
            if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
                self.tx(build_ctrl(0x13, r[5], r[8:12] if len(r)>=12 else b'\x00'*4))
                continue
            # Data from our socket
            sock = r[0] | (r[1] << 8)
            if sock == self.sock and len(r) > 4:
                payload = r[4:]
                if len(payload) >= 2:
                    resp_len = payload[0] | (payload[1] << 8)
                    resp_data = payload[2:2+resp_len]
                    return resp_data.decode('utf-8', errors='replace')
            # Unknown data, print and continue
            print(f"  unexpected: sock={sock} len={len(r)} {r[:16].hex()}", file=sys.stderr)

    def release(self):
        try:
            usb.util.release_interface(self.dev, 0)
        except Exception:
            pass


def main():
    client = BBUSBClient()
    client.claim()
    client.handshake()

    # We need to figure out which mode to use for the USBPort channel.
    # The BB USBPort.registerChannel("NvsHack") creates a named channel
    # that we can connect to. Let's try different approaches.

    # First, try RIM_UsbSerData which is the standard data channel
    modes = ['RIM_UsbSerData', 'NvsHack', 'RIM Desktop']
    connected = False
    for mode in modes:
        sock = client.select_mode(mode)
        if sock is not None:
            if client.open_socket():
                connected = True
                break
            # Try without open_socket for some modes
            connected = True
            break

    if not connected:
        print("Could not connect to any USB mode", file=sys.stderr)
        client.release()
        sys.exit(1)

    if len(sys.argv) > 1:
        # Single command mode
        cmd = ' '.join(sys.argv[1:])
        result = client.send_cmd(cmd)
        print(result)
    else:
        # Interactive mode
        print("Connected to nvshack v16. Commands: PING, INFO, LS, READ, WRITE, HEXREAD, EXISTS")
        print("Type 'quit' to exit.")
        while True:
            try:
                cmd = input("nvshack> ").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not cmd or cmd == 'quit':
                break
            result = client.send_cmd(cmd)
            print(result)

    client.release()


if __name__ == '__main__':
    main()
