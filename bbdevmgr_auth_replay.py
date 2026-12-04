#!/usr/bin/env python3
"""BbDevMgr channel auth replay — establish an authenticated session with the BB 9900.

Based on static analysis of BbDevMgr.exe auth protocol (bbdevmgr_auth_decoded.md):
- Channel protocol with 30 opcodes
- RSA-1024 key exchange + RC4 session encryption
- Standard Windows CryptoAPI operations, replayable with PyCryptodome

The goal is to open a DesktopMgr channel with auth, then send NvStoreDump (0x92).
"""
import usb.core
import usb.util
import struct
import sys
import time
import os

VENDOR_ID = 0x0FCA
OS_PID = 0x8004
EP_OUT = 0x02
EP_IN = 0x82
TIMEOUT = 5000

# Channel protocol opcodes
RESET_REPLY = 0
INFO_REQUEST = 1
INFO_REPLY = 2
CHANNEL_OPEN_REQUEST = 3
CHANNEL_OPEN_ACK = 4
CHANNEL_OPEN_NAK = 5
CHANNEL_OPEN_READY = 6
CHANNEL_TERM_REQUEST = 7
CHANNEL_TERM_ACK = 8
CHANNEL_TERM_NAK = 9
CHANNEL_AUTH_CHALLENGE = 10
CHANNEL_AUTH_RESPONSE = 11
CHANNEL_AUTH_SUCCESS = 12
CHANNEL_AUTH_FAILURE = 13
CHANNEL_QOS_REQUEST = 14
CHANNEL_QOS_REPLY = 15
DEVICE_FAILURE = 16
CHANNEL_AUTH_RESPONSE_NO_UI = 17
QUERY_INFO_REQUEST = 18
QUERY_INFO_REPLY = 19
LARGE_MESSAGE = 20
CHANNEL_AUTH_CHALLENGE2 = 21
CHANNEL_TERM_ALL = 22
INFO_EXTENDED_REQUEST = 23
INFO_EXTENDED_REPLY = 24
CHANNEL_AUTH_RESPONSE2 = 28

OPCODE_NAMES = {
    0: "RESET_REPLY", 1: "INFO_REQUEST", 2: "INFO_REPLY",
    3: "CH_OPEN_REQ", 4: "CH_OPEN_ACK", 5: "CH_OPEN_NAK", 6: "CH_OPEN_READY",
    7: "CH_TERM_REQ", 8: "CH_TERM_ACK", 9: "CH_TERM_NAK",
    10: "AUTH_CHALLENGE", 11: "AUTH_RESPONSE", 12: "AUTH_SUCCESS", 13: "AUTH_FAILURE",
    14: "QOS_REQ", 15: "QOS_REPLY", 16: "DEV_FAILURE",
    17: "AUTH_RESP_NO_UI", 18: "QUERY_INFO_REQ", 19: "QUERY_INFO_REPLY",
    20: "LARGE_MSG", 21: "AUTH_CHALLENGE2", 22: "TERM_ALL",
    23: "INFO_EXT_REQ", 24: "INFO_EXT_REPLY",
    28: "AUTH_RESPONSE2", 29: "AUTH_FAILURE2",
}

def hexdump(data, max_bytes=64):
    if data is None:
        return "None"
    h = ' '.join(f'{b:02x}' for b in data[:max_bytes])
    if len(data) > max_bytes:
        h += f' ... ({len(data)} total)'
    return h

class BbDevMgrSession:
    def __init__(self):
        self.dev = None
        self.seq = 0

    def connect(self):
        self.dev = usb.core.find(idVendor=VENDOR_ID, idProduct=OS_PID)
        if not self.dev:
            print("No device at PID 0x8004")
            sys.exit(1)

        for iface in range(3):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
            except:
                pass

        try:
            self.dev.set_configuration()
        except usb.core.USBError:
            pass
        usb.util.claim_interface(self.dev, 0)
        print(f"Connected: bus={self.dev.bus} addr={self.dev.address}")

    def send_raw(self, data):
        """Send raw USB data."""
        print(f"  TX [{len(data):3d}]: {hexdump(data)}")
        self.dev.write(EP_OUT, data, timeout=TIMEOUT)

    def recv_raw(self, timeout=TIMEOUT):
        """Receive raw USB data."""
        try:
            resp = bytes(self.dev.read(EP_IN, 0x10000, timeout=timeout))
            print(f"  RX [{len(resp):3d}]: {hexdump(resp)}")
            return resp
        except usb.core.USBTimeoutError:
            print("  RX: TIMEOUT")
            return None
        except usb.core.USBError as e:
            print(f"  RX: USB_ERR {e}")
            return None

    def drain(self, timeout=1000, max_pkts=10):
        """Read all pending data."""
        results = []
        for i in range(max_pkts):
            r = self.recv_raw(timeout=timeout)
            if r is None:
                break
            results.append(r)
        return results

    def send_channel_pkt(self, opcode, channel_id=0, data=b''):
        """Build and send a channel protocol packet.

        Barry's channel packet format (from bbdevmgr_analysis.md):
        Socket layer: [socket_num:2][size:2][packet_type][...]
        Inside that, channel layer adds its own header.
        """
        # Based on Barry source: the channel packet on socket 0 carries
        # the channel management protocol.
        # Format appears to be: [channel_id:1][opcode:1][data...]
        # Wrapped in a socket packet
        payload = bytes([channel_id, opcode]) + data
        # Socket layer: socket=0, size=len(payload)+4, type=0 (data?)
        pkt = struct.pack('<HH', 0, len(payload) + 4) + payload
        self.send_raw(pkt)

    def phase1_probe(self):
        """Phase 1: Raw USB probing to understand the wire format.

        Before trying auth, we need to see what the device sends us
        and understand the exact packet framing.
        """
        print("\n=== Phase 1: Raw USB probe ===")

        # First, just listen for anything the device sends on connect
        print("\n--- Drain initial data ---")
        initial = self.drain(timeout=2000)

        # Try Barry's handshake: SelectMode
        # Barry sends a "mode" request to open JL/Desktop/etc
        # But BbDevMgr uses a different channel-based protocol
        # Let's try the channel init sequence

        # Send INFO_REQUEST (opcode 1)
        print("\n--- INFO_REQUEST ---")
        self.send_channel_pkt(INFO_REQUEST, channel_id=0)
        resp = self.drain(timeout=3000)

        # Try QUERY_INFO_REQUEST (opcode 18)
        print("\n--- QUERY_INFO_REQUEST ---")
        self.send_channel_pkt(QUERY_INFO_REQUEST, channel_id=0)
        resp = self.drain(timeout=3000)

        # Try INFO_EXTENDED_REQUEST (opcode 23)
        print("\n--- INFO_EXTENDED_REQUEST ---")
        self.send_channel_pkt(INFO_EXTENDED_REQUEST, channel_id=0)
        resp = self.drain(timeout=3000)

        # Try CHANNEL_OPEN_REQUEST with "DesktopMgr" channel name
        print("\n--- CHANNEL_OPEN_REQUEST (DesktopMgr) ---")
        channel_name = b"DesktopMgr\x00"
        self.send_channel_pkt(CHANNEL_OPEN_REQUEST, channel_id=1, data=channel_name)
        resp = self.drain(timeout=5000)
        for r in resp:
            if len(r) >= 5:
                opcode = r[4] if len(r) > 4 else -1
                name = OPCODE_NAMES.get(opcode, f"UNK_{opcode}")
                print(f"    -> Opcode: {name} (0x{opcode:02x})")
                if opcode == CHANNEL_AUTH_CHALLENGE:
                    print("    >>> GOT AUTH CHALLENGE! Need to build RSA response")
                    return r
                elif opcode == CHANNEL_OPEN_ACK:
                    print("    >>> Channel opened without auth!")
                elif opcode == CHANNEL_OPEN_NAK:
                    print("    >>> Channel open REFUSED")

        return None

    def phase2_format_discovery(self):
        """Phase 2: Try different packet formats to find the right one.

        The Barry channel protocol and BbDevMgr protocol may differ.
        Try various framing approaches.
        """
        print("\n=== Phase 2: Format discovery ===")

        # Approach A: Barry's socket packet format
        # [socket:2LE][size:2LE][type:1][data...]

        # Approach B: Raw command byte
        for fmt_name, builder in [
            ("bare_byte", lambda op: bytes([op])),
            ("2byte", lambda op: bytes([0, op])),
            ("4byte_le", lambda op: struct.pack('<HH', 0, 2) + bytes([op, 0])),
            ("barry_sock", lambda op: struct.pack('<HH', 0, 6) + bytes([op, 0, 0, 0])),
        ]:
            print(f"\n--- Format: {fmt_name}, opcode=INFO_REQUEST ---")
            pkt = builder(INFO_REQUEST)
            self.send_raw(pkt)
            resp = self.drain(timeout=2000)
            if resp:
                print(f"    GOT RESPONSE with format {fmt_name}!")
                return fmt_name, resp

        return None, None

    def close(self):
        if self.dev:
            try:
                usb.util.release_interface(self.dev, 0)
            except:
                pass


def main():
    session = BbDevMgrSession()
    session.connect()

    try:
        # Phase 1: probe with channel packets
        challenge = session.phase1_probe()

        if challenge is None:
            # Phase 2: try different formats
            fmt, resp = session.phase2_format_discovery()
            if fmt:
                print(f"\nWorking format: {fmt}")
            else:
                print("\nNo format produced a response. The device may need")
                print("to be in a specific state (not JL mode, not locked).")
        else:
            print("\nGot auth challenge — ready for Phase 3 (RSA key exchange)")

    finally:
        session.close()


if __name__ == '__main__':
    main()
