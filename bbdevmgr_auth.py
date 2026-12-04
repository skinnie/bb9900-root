#!/usr/bin/env python3
"""
BB 9900 BbDevMgr channel auth + NVS access tool.

Decoded from BbDevMgr.exe static RE (2026-11-28).

Auth protocol:
  1. Send CHANNEL_OPEN_REQUEST with NO payload, channel_id=0xFF (from BbDevMgr.exe RE)
  2. Receive CHANNEL_OPEN_ACK + AUTH_CHALLENGE
  3. AUTH_CHALLENGE contains TLV entries; type=2 value = RC4 session key nonce
  4. Auth response = challenge data encrypted with RC4(nonce)
  5. After AUTH_SUCCESS, all data encrypted with RC4 (separate stream per direction)

The RSA in BbDevMgr.exe is a no-op (exponent e=1) — the RC4 key IS the nonce.
"""

import os
import struct
import sys
import time
import usb.core
import usb.util
from Crypto.Cipher import ARC4


EP_OUT = 0x02
EP_IN  = 0x82
BARRY_TIMEOUT = 5000
VENDOR_ID  = 0x0FCA
PRODUCT_OS = 0x8004


# --- Varint / TLV parsing (matches BbDevMgr 0x40E841 / 0x40E88A) ---

def read_varint(data, offset):
    """Read a varint (7 bits per byte, MSB = continuation). Returns (value, new_offset)."""
    val = 0
    shift = 0
    while offset < len(data) and shift < 32:
        b = data[offset]
        offset += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, offset
        shift += 7
    return None, offset


def find_tlv(data, target_type):
    """Search TLV stream for entry with given type_id. Returns (value_bytes, value_len) or None."""
    offset = 0
    while offset < len(data):
        data_len, offset = read_varint(data, offset)
        if data_len is None:
            return None
        type_id, offset = read_varint(data, offset)
        if type_id is None:
            return None
        if type_id == target_type:
            if offset + data_len <= len(data):
                return data[offset:offset + data_len], data_len
            return None
        offset += data_len
    return None


# --- Channel protocol packet (from SendPacket at 0x41217C) ---

class ChannelPacket:
    """8-byte header + payload."""
    def __init__(self, cmd, channel_id=0, flags=0, seq=0, payload=b''):
        self.cmd = cmd
        self.channel_id = channel_id
        self.flags = flags
        self.seq = seq
        self.payload = payload

    def to_bytes(self):
        total_len = len(self.payload) + 8
        hdr = struct.pack('<BBH BBBB',
            0, 0,                    # reserved
            total_len,               # total length including header
            self.cmd,                # command/opcode
            self.channel_id,         # channel ID
            self.flags,              # flags
            self.seq)                # sequence
        return hdr + self.payload

    @classmethod
    def from_bytes(cls, data):
        if len(data) < 8:
            return None
        _, _, total_len, cmd, ch_id, flags, seq = struct.unpack_from('<BBH BBBB', data)
        payload = data[8:max(8, total_len)] if total_len > 8 else b''
        return cls(cmd, ch_id, flags, seq, payload)

    def __repr__(self):
        names = {
            0: 'RESET_REPLY', 1: 'INFO_REQUEST', 2: 'INFO_REPLY',
            3: 'CHAN_OPEN_REQ', 4: 'CHAN_OPEN_ACK', 5: 'CHAN_OPEN_NAK',
            6: 'CHAN_OPEN_READY', 7: 'CHAN_TERM_REQ', 8: 'CHAN_TERM_ACK',
            9: 'CHAN_TERM_NAK', 10: 'AUTH_CHALLENGE', 11: 'AUTH_RESPONSE',
            12: 'AUTH_SUCCESS', 13: 'AUTH_FAILURE', 14: 'QOS_REQUEST',
            15: 'QOS_REPLY', 16: 'DEVICE_FAILURE',
            17: 'AUTH_RESPONSE_NO_UI', 18: 'QUERY_INFO_REQ', 19: 'QUERY_INFO_REPLY',
            20: 'LARGE_MSG', 21: 'AUTH_CHALLENGE2', 22: 'TERM_ALL',
            23: 'INFO_EXT_REQ', 24: 'INFO_EXT_REPLY',
            28: 'AUTH_RESPONSE2', 29: 'AUTH_FAILURE2',
        }
        name = names.get(self.cmd, f'UNK_{self.cmd:#x}')
        return f'<Pkt {name} ch={self.channel_id} flags={self.flags:#x} seq={self.seq} payload={len(self.payload)}B>'


# --- RC4 auth (decoded from AuthCrypto at 0x40EB77) ---

def process_auth_challenge(payload):
    """
    Parse AUTH_CHALLENGE payload and derive RC4 session key.

    Challenge payload format:
      [0:2] = u16 LE: len1 (first TLV section length)
      [2:4] = u16 LE: len2 (second section length)
      [4:4+len1] = TLV stream (contains type=2 = RC4 key nonce)
      [4+len1:4+len1+len2] = second section

    Returns: (rc4_key, response_payload) or raises on failure.
    """
    if len(payload) < 4:
        raise ValueError(f"Challenge payload too short: {len(payload)} bytes")

    len1, len2 = struct.unpack_from('<HH', payload)
    print(f"  Challenge: len1={len1}, len2={len2}, total_payload={len(payload)}")

    if 4 + len1 + len2 > len(payload):
        raise ValueError(f"Challenge data truncated: need {4+len1+len2}, have {len(payload)}")

    section1 = payload[4:4 + len1]
    section2 = payload[4 + len1:4 + len1 + len2]

    print(f"  Section1 ({len1}B): {section1.hex()}")
    print(f"  Section2 ({len2}B): {section2.hex()}")

    result = find_tlv(section1, 2)
    if result is None:
        raise ValueError("No TLV entry with type=2 found in challenge section1")

    nonce, nonce_len = result
    print(f"  RC4 nonce (TLV type=2, {nonce_len}B): {nonce.hex()}")

    challenge_data = payload[4:4 + len1 + len2]
    send_cipher = ARC4.new(nonce)
    encrypted = send_cipher.encrypt(challenge_data)

    response = struct.pack('<HHH', len1 + len2 + 4, len1, len2) + encrypted

    recv_cipher = ARC4.new(nonce)

    return nonce, send_cipher, recv_cipher, response


def build_auth_response(opcode, channel_id, seq, response_payload):
    """Build the full AUTH_RESPONSE packet."""
    return ChannelPacket(opcode, channel_id, 0, seq, response_payload)


# --- Barry protocol layer ---

class BarryConnection:
    """USB connection using Barry protocol on EP2."""

    def __init__(self, dev=None):
        self.dev = dev
        self.seq = 0
        if dev is None:
            self.dev = usb.core.find(idVendor=VENDOR_ID, idProduct=PRODUCT_OS)
        if self.dev is None:
            raise RuntimeError("BB 9900 not found (looking for 0fca:8004)")

    def claim(self):
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
            except Exception:
                pass
        cfg = self.dev.get_active_configuration()
        if cfg is None:
            self.dev.set_configuration()
        usb.util.claim_interface(self.dev, 0)

    def release(self):
        try:
            usb.util.release_interface(self.dev, 0)
        except Exception:
            pass

    def bulk_write(self, data, timeout=BARRY_TIMEOUT):
        return self.dev.write(EP_OUT, data, timeout=timeout)

    def bulk_read(self, size=4096, timeout=BARRY_TIMEOUT):
        try:
            return bytes(self.dev.read(EP_IN, size, timeout=timeout))
        except usb.core.USBTimeoutError:
            return None

    def drain(self, timeout=200):
        """Drain any pending data."""
        while True:
            d = self.bulk_read(4096, timeout)
            if d is None:
                break

    def next_seq(self):
        s = self.seq
        self.seq = (s + 1) & 0xFF
        return s

    def build_cp(self, op, ch=0xFF, fl=0, pl=b''):
        """Build a Barry control packet (same format as bb9900_rootkit.py)."""
        return struct.pack('<BBHBBBB', 0, 0, 8 + len(pl), op, ch, fl, self.next_seq()) + pl

    def barry_init(self):
        """Proven handshake: ECHO + full attribute set + ExtProp, then reclaim.

        The old version sent [sock][size] framed ECHO/attributes, which the
        device ignored. The working toolkit sends those packets raw.
        """
        self.drain()
        self.bulk_write(self.build_cp(1, 0xFF, pl=os.urandom(8)))
        if self.bulk_read() is None:
            print("  ECHO: no response")
            return False
        print("  ECHO: OK")
        for atype, bsize in [(1, 0x14), (4, 0x08), (5, 0x04), (6, 0x04), (7, 0x04),
                             (8, 0x04), (0xA, 0x04), (0xB, 0x04), (0xC, 0x02),
                             (2, 0x7D0), (3, 0x7D0), (0xD, 0x08), (0xF, 0x0F),
                             (0x10, 0x01), (0x11, 0x04)]:
            self.bulk_write(self.build_cp(5, 0xFF, pl=struct.pack('<HH', bsize, atype)))
            for _ in range(5):
                r = self.bulk_read(2000)
                if r is None or (len(r) >= 8 and r[4] == 6):
                    break
        self.bulk_write(self.build_cp(0x1B, 0xFF, pl=struct.pack('<I', 1)))
        for _ in range(3):
            self.bulk_read(2000)

        usb.util.release_interface(self.dev, 0)
        time.sleep(0.3)
        self.dev = usb.core.find(idVendor=VENDOR_ID, idProduct=PRODUCT_OS)
        if self.dev is None:
            print("  Device gone after attribute exchange")
            return False
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
            except Exception:
                pass
        usb.util.claim_interface(self.dev, 0)
        print("  Barry handshake complete")
        return True

    def select_mode(self, name):
        """SELECT_MODE (0x07); Desktop must be opened before Bypass."""
        payload = name.encode('ascii')[:16].ljust(16, b'\x00')
        self.bulk_write(self.build_cp(7, 0xFF, pl=payload))
        for _ in range(8):
            r = self.bulk_read(3000)
            if r is None:
                return None
            if len(r) >= 8 and r[0] == 0 and r[1] == 0:
                if r[4] == 8:
                    print(f"  {name}: accepted, ch={r[5]}")
                    return r[5]
                if r[4] == 9:
                    print(f"  {name}: REJECTED")
                    return None
            if r[4] == 0x13:
                self.bulk_write(self.build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00' * 4))
        return None

    def open_channel(self, ch):
        """OPEN_SOCKET (0x0A) on a selected mode channel."""
        self.bulk_write(self.build_cp(0x0A, ch, pl=struct.pack('<I', 0x00031000)))
        for _ in range(8):
            r = self.bulk_read(3000)
            if r is None:
                return False
            print(f"  OPEN_SOCKET reply: {r.hex()}")
            if len(r) >= 8 and r[4] == 0x13:
                self.bulk_write(self.build_cp(0x13, r[5], pl=r[8:12] if len(r) >= 12 else b'\x00' * 4))
                continue
            if len(r) >= 8 and r[4] == 0x10:
                print(f"  OPEN_SOCKET ch={ch}: OK")
                return True
            if len(r) >= 5 and r[4] in (0x09, 0x0F):
                print(f"  OPEN_SOCKET ch={ch}: NAK (cmd=0x{r[4]:02X})")
                return False
        return False

    def prepare_bypass(self):
        """Desktop first, then Bypass, then open the Bypass socket."""
        if self.select_mode('RIM Desktop') is None:
            return None
        bypass = self.select_mode('RIM Bypass')
        if bypass is None:
            return None
        self.open_channel(bypass)
        return bypass

    def send_channel_pkt(self, pkt):
        """Send a ChannelPacket on the bypass socket (or socket 0 if no bypass).

        After prepare_bypass(), BbDevMgr sub-protocol runs INSIDE the Bypass
        socket. The ChannelPacket payload is wrapped in Barry socket framing.
        """
        if hasattr(self, 'bypass_sock') and self.bypass_sock is not None:
            inner = pkt.to_bytes()[4:]  # strip the [0,0,len,len] socket-0 header
            frame = struct.pack('<HH', self.bypass_sock, 4 + len(inner)) + inner
            print(f"  TX sock={self.bypass_sock}: {frame.hex()[:80]}{'...' if len(frame) > 40 else ''}")
            self.bulk_write(frame)
        else:
            raw = pkt.to_bytes()
            print(f"  TX: {raw.hex()[:80]}{'...' if len(raw) > 40 else ''}")
            self.bulk_write(raw)
        self.seq += 1

    def send_barry(self, sock, payload):
        """Send a raw payload on a specific Barry socket."""
        frame = struct.pack('<HH', sock, 4 + len(payload)) + payload
        print(f"  TX sock={sock}: {frame.hex()[:80]}{'...' if len(frame) > 40 else ''}")
        self.bulk_write(frame)

    def recv_channel_pkt(self, timeout=BARRY_TIMEOUT):
        """Receive a reply, auto-acking 0x13 sequence packets."""
        while True:
            data = self.bulk_read(65536, timeout)
            if data is None:
                return None
            print(f"  RX raw ({len(data)}B): {data.hex()[:80]}{'...' if len(data) > 40 else ''}")
            if len(data) < 8:
                continue
            # Auto-ACK sequence packets on socket 0
            if data[0] == 0 and data[1] == 0 and len(data) >= 8 and data[4] == 0x13:
                self.bulk_write(self.build_cp(0x13, data[5], pl=data[8:12] if len(data) >= 12 else b'\x00' * 4))
                continue
            # Parse data from bypass socket or socket 0
            sock = data[0] | (data[1] << 8)
            if hasattr(self, 'bypass_sock') and self.bypass_sock is not None and sock == self.bypass_sock:
                # Data from bypass socket — parse inner as channel packet
                inner = data[4:]
                if len(inner) >= 4:
                    pkt = ChannelPacket.from_bytes(b'\x00\x00' + struct.pack('<H', len(inner)+4) + inner)
                    if pkt:
                        print(f"  Parsed (bypass): {pkt}")
                    return pkt
            pkt = ChannelPacket.from_bytes(data)
            if pkt:
                print(f"  Parsed: {pkt}")
            return pkt


# --- Raw USB mode (bypass Barry, send channel packets directly) ---

class RawUSBConnection:
    """Direct USB bulk transfer without Barry protocol layer."""

    def __init__(self, dev=None):
        self.dev = dev
        self.seq = 0
        if dev is None:
            self.dev = usb.core.find(idVendor=VENDOR_ID, idProduct=PRODUCT_OS)
        if self.dev is None:
            raise RuntimeError("BB 9900 not found (looking for 0fca:8004)")

    def claim(self):
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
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

    def send_channel_pkt(self, pkt):
        raw = pkt.to_bytes()
        self.dev.write(EP_OUT, raw, timeout=BARRY_TIMEOUT)
        self.seq += 1

    def recv_channel_pkt(self, timeout=BARRY_TIMEOUT):
        try:
            data = bytes(self.dev.read(EP_IN, 4096, timeout=timeout))
        except usb.core.USBTimeoutError:
            return None
        if len(data) < 8:
            print(f"  Short raw response ({len(data)}B): {data.hex()}")
            return None
        return ChannelPacket.from_bytes(data)


# --- NVS commands (after auth) ---

def build_nvs_read(prop_id, send_cipher):
    """Build NVS property read command (opcode 0x92), encrypted."""
    nvs_cmd = struct.pack('<BBI', 0x92, 0x01, prop_id)  # read property
    if send_cipher:
        nvs_cmd = send_cipher.encrypt(nvs_cmd)
    return nvs_cmd


def build_nvs_write(prop_id, value, send_cipher):
    """Build NVS property write command (opcode 0x92), encrypted."""
    nvs_cmd = struct.pack('<BBI', 0x92, 0x02, prop_id) + value  # write property
    if send_cipher:
        nvs_cmd = send_cipher.encrypt(nvs_cmd)
    return nvs_cmd


def build_javadiag_request(send_cipher):
    """Build JAVADIAG_DUMP request (opcode 0x93) — UNGATED NVS access.

    After sending 0x93, device enters JavaDiag sub-protocol:
    - Device sends 0x64 (HELLO ACK)
    - Then accepts sub-commands: 0x00 (data), 0x68 (dump), 0x7A (done)
    """
    cmd = bytes([0x93])
    if send_cipher:
        cmd = send_cipher.encrypt(cmd)
    return cmd


def build_javadiag_subcmd(subcmd, data=b'', send_cipher=None):
    """Build a JavaDiag sub-command (sent after 0x93 handshake)."""
    payload = bytes([subcmd]) + data
    if send_cipher:
        payload = send_cipher.encrypt(payload)
    return payload


# --- Main auth flow ---

def run_auth(conn, channel_name=""):
    """
    Run the full BbDevMgr auth flow:
    1. INFO_REQUEST → verify connectivity
    2. CHANNEL_OPEN_REQUEST → open channel (NO payload, channel_id=0xFF per BbDevMgr.exe RE)
    3. Handle AUTH_CHALLENGE → derive RC4 key → send AUTH_RESPONSE
    4. Return (send_cipher, recv_cipher) on success
    """
    print(f"\n[1] Sending INFO_REQUEST...")
    info_req = ChannelPacket(cmd=1, channel_id=0, seq=conn.seq)
    conn.send_channel_pkt(info_req)

    resp = conn.recv_channel_pkt()
    if resp is None:
        print("  No response to INFO_REQUEST")
        return None
    print(f"  Got: {resp}")
    if resp.payload:
        print(f"  Payload: {resp.payload.hex()}")

    # BbDevMgr.exe sends CHANNEL_OPEN_REQUEST with NO payload and channel_id=0xFF
    # Previous attempts that sent a channel name as payload crashed the device
    chan_id_to_try = 0xFF
    if channel_name:
        if channel_name.startswith('0x'):
            chan_id_to_try = int(channel_name, 16)
            channel_name = ''
        elif channel_name.isdigit():
            chan_id_to_try = int(channel_name)
            channel_name = ''

    if channel_name:
        print(f"\n[2] Sending CHANNEL_OPEN_REQUEST with name '{channel_name}'...")
        name_bytes = channel_name.encode('ascii') + b'\x00'
        open_req = ChannelPacket(cmd=3, channel_id=chan_id_to_try, seq=conn.seq, payload=name_bytes)
    else:
        print(f"\n[2] Sending CHANNEL_OPEN_REQUEST (no payload, ch=0x{chan_id_to_try:02X})...")
        open_req = ChannelPacket(cmd=3, channel_id=chan_id_to_try, seq=conn.seq)
    conn.send_channel_pkt(open_req)

    # Read responses — expect OPEN_ACK then AUTH_CHALLENGE
    auth_challenge = None
    assigned_channel = None
    for i in range(5):
        try:
            resp = conn.recv_channel_pkt(timeout=3000)
        except Exception as e:
            print(f"  Response {i}: USB error: {e}")
            break
        if resp is None:
            print(f"  Response {i}: timeout")
            continue
        print(f"  Response {i}: {resp}")
        if resp.payload:
            print(f"  Payload: {resp.payload[:64].hex()}{'...' if len(resp.payload) > 64 else ''}")

        if resp.cmd == 4:  # CHANNEL_OPEN_ACK
            assigned_channel = resp.channel_id
            print(f"  Channel assigned: {assigned_channel}")
            time.sleep(0.1)  # brief pause before reading next
        elif resp.cmd == 10:  # AUTH_CHALLENGE
            auth_challenge = resp
            break
        elif resp.cmd == 21:  # AUTH_CHALLENGE2
            auth_challenge = resp
            break
        elif resp.cmd == 5:  # OPEN_NAK
            print("  Channel open REJECTED")
            return None
        elif resp.cmd == 0:  # RESET_REPLY
            print("  Got RESET — command not understood")
            return None

    if auth_challenge is None:
        print("  No AUTH_CHALLENGE received")
        return None

    print(f"\n[3] Processing AUTH_CHALLENGE ({len(auth_challenge.payload)} bytes)...")
    try:
        nonce, send_cipher, recv_cipher, response_payload = process_auth_challenge(
            auth_challenge.payload)
    except ValueError as e:
        print(f"  AUTH_CHALLENGE parse error: {e}")
        # Dump raw for analysis
        print(f"  Raw payload: {auth_challenge.payload.hex()}")
        return None

    # Determine response opcode: AUTH_RESPONSE (11) or AUTH_RESPONSE2 (28)
    resp_opcode = 11 if auth_challenge.cmd == 10 else 28
    print(f"\n[4] Sending AUTH_RESPONSE (opcode {resp_opcode})...")
    auth_resp = ChannelPacket(
        cmd=resp_opcode,
        channel_id=auth_challenge.channel_id,
        seq=conn.seq,
        payload=response_payload)
    conn.send_channel_pkt(auth_resp)

    result = conn.recv_channel_pkt(timeout=5000)
    if result is None:
        print("  No response to AUTH_RESPONSE")
        return None
    print(f"  Got: {result}")
    if result.payload:
        print(f"  Payload: {result.payload.hex()}")

    if result.cmd == 12:  # AUTH_SUCCESS
        print("\n  *** AUTH SUCCESS! Channel encrypted. ***")
        chan_id = assigned_channel if assigned_channel is not None else auth_challenge.channel_id
        print(f"  Authenticated channel ID: {chan_id}")
        return send_cipher, recv_cipher, chan_id
    elif result.cmd == 13:  # AUTH_FAILURE
        print("  AUTH FAILURE")
        return None
    else:
        print(f"  Unexpected response: opcode {result.cmd}")
        return None


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else 'barry'
    channel = sys.argv[2] if len(sys.argv) > 2 else ''

    print(f"BB 9900 BbDevMgr Auth Tool")
    print(f"Mode: {mode}, Channel: '{channel}' (empty = no-payload open per BbDevMgr RE)")
    print(f"Looking for device 0fca:8004...")

    if mode == 'barry':
        conn = BarryConnection()
        conn.claim()
        print("Device found, starting Barry init...")

        if not conn.barry_init():
            print("Barry init failed")
            conn.release()
            return

        bypass_ch = conn.prepare_bypass()
        if bypass_ch is None:
            print("Desktop-first failed — trying Bypass directly...")
            bypass = conn.select_mode('RIM Bypass')
            if bypass is not None:
                conn.open_channel(bypass)
                bypass_ch = bypass
            else:
                print("Bypass also rejected")
                conn.release()
                return
        conn.bypass_sock = bypass_ch
        print(f"Barry init complete — Bypass ch={bypass_ch}")
    elif mode == 'desktop':
        conn = BarryConnection()
        conn.claim()
        print("Device found, starting Barry init...")

        if not conn.barry_init():
            print("Barry init failed")
            conn.release()
            return

        desktop_ch = conn.select_mode('RIM Desktop')
        if desktop_ch is None:
            print("Desktop mode rejected")
            conn.release()
            return
        conn.open_channel(desktop_ch)
        conn.bypass_sock = None
        # Send BbDevMgr channel packets on the desktop socket
        conn.desktop_sock = desktop_ch
        print(f"Barry init complete — Desktop ch={desktop_ch}")

        # Override send/recv to use desktop socket directly
        orig_send = conn.send_channel_pkt
        def desktop_send(pkt):
            raw = pkt.to_bytes()
            frame = struct.pack('<HH', desktop_ch, len(raw)) + raw
            print(f"  TX desk={desktop_ch}: {frame.hex()[:80]}{'...' if len(frame) > 40 else ''}")
            conn.bulk_write(frame)
            conn.seq += 1
        conn.send_channel_pkt = desktop_send

        orig_recv = conn.recv_channel_pkt
        def desktop_recv(timeout=BARRY_TIMEOUT):
            while True:
                data = conn.bulk_read(65536, timeout)
                if data is None:
                    return None
                print(f"  RX ({len(data)}B): {data.hex()[:80]}{'...' if len(data) > 40 else ''}")
                if len(data) < 4:
                    continue
                sock = data[0] | (data[1] << 8)
                # Auto-ack sequence packets
                if sock == 0 and len(data) >= 8 and data[4] == 0x13:
                    conn.bulk_write(conn.build_cp(0x13, data[5], pl=data[8:12] if len(data) >= 12 else b'\x00'*4))
                    continue
                if sock == desktop_ch and len(data) > 4:
                    inner = data[4:]
                    if len(inner) >= 8:
                        pkt = ChannelPacket.from_bytes(inner)
                        if pkt:
                            print(f"  Parsed desk: {pkt}")
                            return pkt
                    # If inner is too short for ChannelPacket, return raw
                    print(f"  Desktop raw inner ({len(inner)}B): {inner.hex()}")
                    return ChannelPacket(cmd=inner[0] if inner else 0, payload=inner[1:] if len(inner)>1 else b'')
        conn.recv_channel_pkt = desktop_recv
    elif mode == 'hybrid':
        # Barry handshake (attributes + ExtProp + re-enum) then BbDevMgr ChannelPackets directly
        conn = BarryConnection()
        conn.claim()
        print("Device found, starting Barry init...")

        if not conn.barry_init():
            print("Barry init failed")
            conn.release()
            return

        # DON'T select any mode — send BbDevMgr ChannelPackets directly
        conn.bypass_sock = None
        print("Barry handshake done, sending BbDevMgr directly (no mode)")

        def hybrid_send(pkt):
            raw = pkt.to_bytes()
            print(f"  TX: {raw.hex()[:80]}{'...' if len(raw) > 40 else ''}")
            conn.bulk_write(raw)
            conn.seq += 1
        conn.send_channel_pkt = hybrid_send

        def hybrid_recv(timeout=BARRY_TIMEOUT):
            while True:
                data = conn.bulk_read(65536, timeout)
                if data is None:
                    return None
                print(f"  RX ({len(data)}B): {data.hex()[:80]}{'...' if len(data) > 40 else ''}")
                if len(data) < 8:
                    continue
                # Auto-ack sequence on socket 0
                if data[0] == 0 and data[1] == 0 and data[4] == 0x13:
                    conn.bulk_write(conn.build_cp(0x13, data[5], pl=data[8:12] if len(data) >= 12 else b'\x00'*4))
                    continue
                pkt = ChannelPacket.from_bytes(data)
                if pkt:
                    print(f"  Parsed: {pkt}")
                    return pkt
        conn.recv_channel_pkt = hybrid_recv
    elif mode == 'raw':
        conn = RawUSBConnection()
        conn.claim()
        conn.drain()
        print("Device found, raw USB mode")
    else:
        print(f"Unknown mode: {mode}")
        return

    try:
        result = run_auth(conn, channel)
        if result:
            send_cipher, recv_cipher, chan_id = result
            print("\n=== Channel authenticated! ===")
            print(f"Ready to send loader commands on channel {chan_id}.")

            # Strategy 1: Try JAVADIAG_DUMP (0x93) — UNGATED
            # 0x93 shares the SAME sub-protocol as NvStoreDump (0x92) but
            # skips the gatekeeper. Sub-commands:
            #   0x00 = data request (device sends NVS dump back) = NVS READ
            #   0x68 = data upload (host sends NVS data) = NVS WRITE
            #   0x7A = completion
            print("\n[A] Trying JAVADIAG_DUMP (0x93, ungated)...")
            jd_cmd = build_javadiag_request(send_cipher)
            jd_pkt = ChannelPacket(cmd=20, channel_id=chan_id, seq=conn.seq, payload=jd_cmd)
            conn.send_channel_pkt(jd_pkt)

            jd_resp = conn.recv_channel_pkt(timeout=5000)
            if jd_resp:
                if jd_resp.payload:
                    jd_dec = recv_cipher.decrypt(jd_resp.payload)
                    print(f"  JavaDiag response: {jd_dec.hex()}")
                    if jd_dec and jd_dec[0] == 0x64:
                        print("  Got 0x64 ACK — JavaDiag sub-protocol active!")

                        # Step 1: Send sub-command 0x00 to READ NVS data
                        print("\n  [A1] Sending sub-cmd 0x00 (NVS READ)...")
                        subcmd = build_javadiag_subcmd(0x00, send_cipher=send_cipher)
                        sub_pkt = ChannelPacket(cmd=20, channel_id=chan_id, seq=conn.seq, payload=subcmd)
                        conn.send_channel_pkt(sub_pkt)

                        nvs_data = bytearray()
                        for i in range(50):
                            dump_resp = conn.recv_channel_pkt(timeout=3000)
                            if dump_resp is None:
                                print(f"  NVS packet {i}: timeout")
                                break
                            if dump_resp.payload:
                                dump_dec = recv_cipher.decrypt(dump_resp.payload)
                                nvs_data.extend(dump_dec)
                                print(f"  NVS packet {i} ({len(dump_dec)}B): {dump_dec[:32].hex()}{'...' if len(dump_dec)>32 else ''}")
                                if len(dump_dec) == 0 or (len(dump_dec) > 0 and dump_dec[0] == 0x7A):
                                    print("  End of NVS dump")
                                    break

                        if nvs_data:
                            dump_path = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvs_dump.bin'
                            with open(dump_path, 'wb') as f:
                                f.write(nvs_data)
                            print(f"  Saved {len(nvs_data)} bytes to {dump_path}")

                            # Look for property 0x32 in the dump
                            for off in range(len(nvs_data) - 4):
                                if nvs_data[off] == 0x32 and nvs_data[off+1] == 0x00:
                                    print(f"  FOUND prop 0x32 candidate at offset {off}: {nvs_data[off:off+16].hex()}")

                        # Step 2: Send sub-cmd 0x7A (done)
                        print("\n  [A2] Sending sub-cmd 0x7A (done)...")
                        done_cmd = build_javadiag_subcmd(0x7A, send_cipher=send_cipher)
                        done_pkt = ChannelPacket(cmd=20, channel_id=chan_id, seq=conn.seq, payload=done_cmd)
                        conn.send_channel_pkt(done_pkt)
                else:
                    print(f"  JavaDiag response (no payload): {jd_resp}")
            else:
                print("  No JavaDiag response")

            # Strategy 2: Try NvStoreDump (0x92) — GATED but worth testing
            print("\n[B] Trying NvStoreDump 0x92 (gated, may fail)...")
            nvs_read = build_nvs_read(0x32, send_cipher)
            data_pkt = ChannelPacket(cmd=20, channel_id=chan_id, seq=conn.seq, payload=nvs_read)
            conn.send_channel_pkt(data_pkt)

            resp = conn.recv_channel_pkt(timeout=5000)
            if resp:
                print(f"  NVS response: {resp}")
                if resp.payload:
                    decrypted = recv_cipher.decrypt(resp.payload)
                    print(f"  Decrypted: {decrypted.hex()}")
            else:
                print("  No NVS response")
        else:
            print("\nAuth failed. See output above for details.")
    finally:
        conn.release()


if __name__ == '__main__':
    main()
