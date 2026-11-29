#!/usr/bin/env python3
"""
BB 9900 NVS Property 0x32 Write Tool — Windows
================================================
Sets NVS property 0x32 to 0 (signing bypass = root).

Requires:
  - Windows (BbDevMgr channel needs Windows USB driver)
  - Python 3.8+
  - pip install pyusb   (or: pip install libusb)
  - Zadig: install WinUSB or libusb-win32 driver for "BlackBerry" (0FCA:8001)
    Download from https://zadig.akeo.ie/

Protocol flow:
  1. Open USB device (EP2 out 0x02, EP2 in 0x82 — or whichever EP responds)
  2. Barry protocol: select "RIM Bypass" mode
  3. BbDevMgr: INFO_REQUEST → INFO_REPLY
  4. BbDevMgr: CHANNEL_OPEN (ch=0xFF, bare) → OPEN_ACK → AUTH_CHALLENGE
  5. Auth: extract TLV type=2 nonce, RC4-encrypt challenge data, send AUTH_RESPONSE
  6. JAVADIAG_DUMP (0x93): send on the channel → ACK, then sub-commands for NVS write

If this script can't talk to the device (EP issues), fall back to:
  - USBPcap + Wireshark: capture BbDevMgr.exe session
  - Or: use BbDevMgr.exe directly (BB Desktop Manager) and capture with Wireshark
"""

import struct
import sys
import time
import os

try:
    import usb.core
    import usb.util
    HAS_PYUSB = True
except ImportError:
    HAS_PYUSB = False

try:
    from Crypto.Cipher import ARC4
    HAS_CRYPTO = True
except ImportError:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        HAS_CRYPTO = True
        ARC4 = None  # will use cryptography instead
    except ImportError:
        HAS_CRYPTO = False


VID = 0x0FCA
PID = 0x8001
TIMEOUT = 5000

# BbDevMgr packet format: [reserved:1][reserved:1][total_len:2LE][cmd:1][ch_id:1][flags:1][seq:1][payload...]
# Barry packet format: [socket:2LE][size:2LE][data...]

def hexdump(data, prefix="  "):
    for i in range(0, len(data), 16):
        h = ' '.join('%02x' % b for b in data[i:i+16])
        a = ''.join(chr(b) if 32 <= b < 127 else '.' for b in data[i:i+16])
        print('%s%04x: %-48s %s' % (prefix, i, h, a))


def rc4_encrypt(key, data):
    if ARC4 is not None:
        return ARC4.new(key).encrypt(data)
    else:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        cipher = Cipher(algorithms.ARC4(key), mode=None)
        encryptor = cipher.encryptor()
        return encryptor.update(data)


def parse_tlv(data):
    """Parse BbDevMgr TLV stream. Returns list of (type_id, value)."""
    entries = []
    pos = 0
    while pos < len(data):
        # Read varint for data_length
        data_len, pos = read_varint(data, pos)
        if pos >= len(data):
            break
        # Read varint for type_id
        type_id, pos = read_varint(data, pos)
        # Read value
        if pos + data_len > len(data):
            break
        value = data[pos:pos + data_len]
        pos += data_len
        entries.append((type_id, value))
    return entries


def read_varint(data, pos):
    result = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            break
        shift += 7
    return result, pos


class BB9900:
    def __init__(self):
        self.dev = None
        self.ep_out = None
        self.ep_in = None
        self.seq = 0

    def open(self):
        if not HAS_PYUSB:
            print("ERROR: pyusb not installed. Run: pip install pyusb")
            print("Also install libusb: download from https://github.com/libusb/libusb/releases")
            return False

        self.dev = usb.core.find(idVendor=VID, idProduct=PID)
        if self.dev is None:
            print("ERROR: BB 9900 not found (0FCA:8001)")
            print("Make sure the device is connected and Zadig WinUSB driver is installed")
            return False

        print("Device found: %04x:%04x" % (VID, PID))

        # Try to claim the interface
        try:
            if self.dev.is_kernel_driver_active(0):
                self.dev.detach_kernel_driver(0)
        except (usb.core.USBError, NotImplementedError):
            pass

        try:
            self.dev.set_configuration()
        except usb.core.USBError:
            pass  # might already be configured

        try:
            usb.util.claim_interface(self.dev, 0)
        except usb.core.USBError as e:
            print("WARNING: Could not claim interface: %s" % e)

        # Try different endpoint pairs
        for ep_pair in [(0x02, 0x82), (0x04, 0x84), (0x01, 0x81), (0x03, 0x83)]:
            ep_out, ep_in = ep_pair
            print("Trying EP pair 0x%02x/0x%02x..." % (ep_out, ep_in), end=" ")
            try:
                # Send a probe and see if we get a response
                self.dev.write(ep_out, b'\x00' * 4, timeout=1000)
                try:
                    data = self.dev.read(ep_in, 4096, timeout=2000)
                    print("RESPONDS (%d bytes)" % len(data))
                    self.ep_out = ep_out
                    self.ep_in = ep_in
                    return True
                except usb.core.USBTimeoutError:
                    print("no response")
            except usb.core.USBError as e:
                print("error: %s" % e)

        # If probing fails, default to EP2
        print("No endpoint responded to probe. Defaulting to EP2 (0x02/0x82)")
        self.ep_out = 0x02
        self.ep_in = 0x82
        return True

    def write(self, data):
        self.dev.write(self.ep_out, data, timeout=TIMEOUT)

    def read(self, size=4096, timeout=TIMEOUT):
        try:
            return bytes(self.dev.read(self.ep_in, size, timeout=timeout))
        except usb.core.USBTimeoutError:
            return None

    def barry_select_mode(self, mode_name="RIM Bypass"):
        """Send Barry mode select packet."""
        # Barry mode select: socket=0, cmd=SB_COMMAND_SELECT_MODE(0x01)
        # Packet: [socket:2LE][size:2LE][cmd:1][unknown:1][socket:2LE][mode_name...]
        name_bytes = mode_name.encode('ascii') + b'\x00' * (16 - len(mode_name))
        pkt = struct.pack('<HHBBH', 0, 4 + 2 + 16, 0x01, 0xFF, 0)  # select mode
        pkt += name_bytes[:16]
        print("Select mode '%s'..." % mode_name)
        self.write(pkt)
        resp = self.read(timeout=5000)
        if resp:
            print("Mode select response (%d bytes):" % len(resp))
            hexdump(resp)
            return resp
        print("No response to mode select")
        return None

    def bbdevmgr_pkt(self, cmd, ch_id=0xFF, flags=0, payload=b''):
        """Build BbDevMgr packet."""
        total_len = 8 + len(payload)
        pkt = struct.pack('<BBHBBBB',
                          0x00, 0x00,       # reserved
                          total_len,         # total length LE
                          cmd,               # command byte
                          ch_id,             # channel ID
                          flags,             # flags
                          self.seq)          # sequence
        self.seq = (self.seq + 1) & 0xFF
        return pkt + payload

    def bbdevmgr_send_recv(self, cmd, ch_id=0xFF, flags=0, payload=b'',
                            label="", timeout=TIMEOUT):
        pkt = self.bbdevmgr_pkt(cmd, ch_id, flags, payload)
        print("\n--- %s ---" % label)
        print("Send:"); hexdump(pkt)
        self.write(pkt)
        resp = self.read(timeout=timeout)
        if resp:
            print("Recv (%d bytes):" % len(resp)); hexdump(resp)
        else:
            print("No response (timeout)")
        return resp

    def do_auth(self, challenge_data):
        """Process AUTH_CHALLENGE and send AUTH_RESPONSE."""
        # Challenge format: [len1:2LE][len2:2LE][section1][section2]
        if len(challenge_data) < 4:
            print("Challenge too short")
            return False

        len1, len2 = struct.unpack_from('<HH', challenge_data, 0)
        section1 = challenge_data[4:4 + len1]
        section2 = challenge_data[4 + len1:4 + len1 + len2]

        print("Challenge: len1=%d len2=%d" % (len1, len2))
        print("Section 1:"); hexdump(section1)

        # Parse TLV in section1 to find type=2 (RC4 nonce)
        tlvs = parse_tlv(section1)
        nonce = None
        for type_id, value in tlvs:
            print("TLV type=%d len=%d" % (type_id, len(value)))
            if type_id == 2:
                nonce = value
                print("RC4 NONCE (type=2):"); hexdump(nonce)

        if nonce is None:
            print("ERROR: No TLV type=2 (RC4 nonce) in challenge")
            return False

        if not HAS_CRYPTO:
            print("ERROR: No crypto library. Run: pip install pycryptodome")
            print("       Or: pip install cryptography")
            print("Nonce for manual use:"); hexdump(nonce)
            return False

        # RC4-encrypt the challenge data (sections 1+2 together)
        all_data = section1 + section2
        encrypted = rc4_encrypt(nonce, all_data)

        # Build AUTH_RESPONSE payload: [total_len:2LE][len1:2LE][len2:2LE][encrypted]
        resp_payload = struct.pack('<HHH', len1 + len2 + 4, len1, len2)
        resp_payload += encrypted

        # Send AUTH_RESPONSE (cmd=11)
        result = self.bbdevmgr_send_recv(11, ch_id=0xFF, payload=resp_payload,
                                          label="AUTH_RESPONSE")
        if result and len(result) > 4:
            cmd_byte = result[4] if len(result) > 4 else 0
            if cmd_byte == 12:  # AUTH_SUCCESS
                print("AUTH SUCCESS!")
                return True
            elif cmd_byte == 13:  # AUTH_FAILURE
                print("AUTH FAILURE")
                return False

        return False

    def javadiag_dump(self):
        """Send JAVADIAG_DUMP (0x93) and perform NVS read/write."""
        # On the BbDevMgr channel, JAVADIAG_DUMP is sent as channel data
        # First send 0x93 to initiate
        # The device should respond with 0x64 ACK

        print("\n=== JAVADIAG_DUMP ===")

        # Send 0x93 as channel data
        resp = self.bbdevmgr_send_recv(0x93, ch_id=0xFF,
                                        label="JAVADIAG_DUMP initiate")
        if resp is None:
            print("No response to JAVADIAG_DUMP")
            return False

        # Read NVS: sub-command 0x00
        print("\n=== NVS READ (sub-cmd 0x00) ===")
        resp = self.bbdevmgr_send_recv(0x00, ch_id=0xFF,
                                        label="NVS READ request")
        if resp:
            print("NVS data received")
            # Look for property 0x32 in the dump
            self._parse_nvs_dump(resp)

        return True

    def javadiag_write_nvs(self, prop_id=0x32, value=0):
        """Write NVS property via JAVADIAG_DUMP sub-command 0x68."""
        print("\n=== NVS WRITE prop=0x%02x value=%d ===" % (prop_id, value))

        # Sub-command 0x68: upload data to device
        # Format: [sub_cmd:1][prop_id:1][value:4LE] (approximate — may need capture)
        payload = struct.pack('<BBi', 0x68, prop_id, value)
        resp = self.bbdevmgr_send_recv(0x68, ch_id=0xFF, payload=payload,
                                        label="NVS WRITE 0x%02x = %d" % (prop_id, value))

        # Completion signal
        resp = self.bbdevmgr_send_recv(0x7A, ch_id=0xFF,
                                        label="NVS WRITE complete (0x7A)")

        return resp is not None

    def _parse_nvs_dump(self, data):
        """Try to find NVS properties in dumped data."""
        print("Dump (%d bytes):" % len(data))
        hexdump(data)
        # Known BB 9900 bootrom NVS properties:
        # 0x01, 0x02, 0x03, 0x04, 0x07, 0x0b, 0x3b, 0x41, 0x43, 0x49, 0x51
        # Property 0x32 is ABSENT from the bootrom table (11 properties)


def main():
    print("BB 9900 NVS Write Tool")
    print("=" * 40)
    print("Target: Set NVS property 0x32 = 0 (signing bypass)")
    print()

    bb = BB9900()
    if not bb.open():
        return 1

    # Strategy 1: Try Barry protocol to select RIM Bypass, then BbDevMgr
    print("\n=== Strategy 1: Barry Bypass + BbDevMgr ===")
    resp = bb.barry_select_mode("RIM Bypass")

    if resp:
        # Try INFO_REQUEST
        resp = bb.bbdevmgr_send_recv(1, ch_id=0, label="INFO_REQUEST")
        if resp and len(resp) > 4 and resp[4] == 2:
            print("INFO_REPLY received!")

            # CHANNEL_OPEN (bare, ch=0xFF)
            resp = bb.bbdevmgr_send_recv(3, ch_id=0xFF, label="CHANNEL_OPEN bare")
            if resp:
                cmd = resp[4] if len(resp) > 4 else 0
                if cmd == 4:
                    print("OPEN_ACK received!")
                elif cmd == 10:
                    print("AUTH_CHALLENGE received!")
                    # Auth challenge might come in OPEN_ACK or separately
                    challenge_payload = resp[8:] if len(resp) > 8 else b''
                    if bb.do_auth(challenge_payload):
                        bb.javadiag_dump()
                        bb.javadiag_write_nvs(0x32, 0)

                # Check for AUTH_CHALLENGE in next packet
                auth = bb.read(timeout=3000)
                if auth and len(auth) > 4 and auth[4] == 10:
                    print("AUTH_CHALLENGE received (separate packet)")
                    challenge_payload = auth[8:] if len(auth) > 8 else b''
                    if bb.do_auth(challenge_payload):
                        bb.javadiag_dump()
                        bb.javadiag_write_nvs(0x32, 0)

    # Strategy 2: Try all EP pairs with raw BbDevMgr (no Barry)
    print("\n=== Strategy 2: Raw BbDevMgr on all endpoints ===")
    for ep_out, ep_in in [(0x04, 0x84), (0x01, 0x81), (0x03, 0x83)]:
        try:
            bb.ep_out = ep_out
            bb.ep_in = ep_in
            print("\nTrying EP 0x%02x/0x%02x..." % (ep_out, ep_in))
            resp = bb.bbdevmgr_send_recv(1, ch_id=0, label="INFO_REQUEST on EP%d" % (ep_out))
            if resp:
                print("GOT RESPONSE on EP 0x%02x!" % ep_out)
                break
        except usb.core.USBError as e:
            print("EP 0x%02x error: %s" % (ep_out, e))

    print("\n" + "=" * 40)
    print("If no strategy worked, use BbDevMgr.exe on Windows:")
    print("1. Install BlackBerry Desktop Manager (any version)")
    print("2. Connect BB 9900")
    print("3. Run USBPcap to capture the USB traffic")
    print("4. In BbDevMgr.exe: Tools > Java Diagnostic Dump")
    print("5. Save the capture (.pcap) and bring it to Linux for analysis")
    print()
    print("Volume backdoor (physical keyboard):")
    print("  D, U, D, U, D + H  (down, up, down, up, down, then H)")
    print("  This is ungated — no auth needed, zero risk.")
    return 0


if __name__ == '__main__':
    sys.exit(main())
