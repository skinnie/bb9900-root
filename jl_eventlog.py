#!/usr/bin/env python3 -Iu
"""Read event log from BB 9900 via JavaLoader protocol.

Protocol (from Barry m_javaloader.cc GetEventlog):
  1. Send GET_LOG (0x73) single cmd → ACK (0x64)
  2. Receive pushed packet: [sock][size][count BE u16 at JLResponse.expect offset]
  3. For each entry i:
     a. Send GET_LOG_ENTRY (0x74) + data(BE u16 index) → ACK (0x64)
     b. Receive pushed packet: [sock][size][entry_size BE u16][text...]
"""
import usb.core, usb.util, struct, sys, time, os, re

EP_OUT = 0x02; EP_IN = 0x82

seq_ctr = [0]
def next_seq():
    s = seq_ctr[0]; seq_ctr[0] = (s + 1) & 0xFF; return s

def build_ctrl(cmd, sock_num=0x00FF, payload=b''):
    s = next_seq()
    return struct.pack('<HHBHB', 0, 8 + len(payload), cmd, sock_num, s) + payload

def is_seq_pkt(r):
    return len(r) == 12 and r[0] == 0 and r[1] == 0 and r[4] == 0x13

class BB:
    def __init__(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev: sys.exit('No BB device (0x8004)')
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface): self.dev.detach_kernel_driver(iface)
            except: pass
        try: self.dev.set_configuration()
        except: pass
        usb.util.claim_interface(self.dev, 0)

    def tx(self, data): self.dev.write(EP_OUT, data, timeout=5000)
    def rx(self, t=5000):
        try: return bytes(self.dev.read(EP_IN, 0x10000, timeout=t))
        except: return None
    def handle_seq(self, r):
        if is_seq_pkt(r):
            self.tx(build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0]))
            return True
        return False
    def drain(self, t=1000):
        while True:
            r = self.rx(t)
            if r is None: break
            self.handle_seq(r); t = 300
    def reconnect(self):
        try: usb.util.release_interface(self.dev, 0)
        except: pass
        try: usb.util.dispose_resources(self.dev)
        except: pass
        time.sleep(1)
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev: sys.exit('Device lost')
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface): self.dev.detach_kernel_driver(iface)
            except: pass
        usb.util.claim_interface(self.dev, 0)

def negotiate_attributes(bb):
    seq_ctr[0] = 0
    bb.tx(build_ctrl(1, 0x00FF, os.urandom(8)))
    for _ in range(5):
        r = bb.rx(3000)
        if r and len(r) >= 8 and r[4] == 0x02: break
    for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                          (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                          (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
        bb.tx(build_ctrl(5, 0x00FF, struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = bb.rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6): break

def open_javaloader(bb):
    negotiate_attributes(bb)
    bb.tx(build_ctrl(0x1B, 0x00FF, struct.pack('<I', 1)))
    for _ in range(3): bb.rx(2000)
    bb.reconnect()
    negotiate_attributes(bb)

    bb.tx(build_ctrl(0x07, 0x00FF, b'RIM_JavaLoader\x00\x00'))
    jl_socket = None
    for _ in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.handle_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            if r[4] == 0x08:
                jl_socket = struct.unpack_from('<H', r, 5)[0]
                break
            elif r[4] == 0x09:
                sys.exit("JavaLoader rejected")
    if jl_socket is None:
        sys.exit("JavaLoader timeout")

    bb.tx(build_ctrl(0x0A, jl_socket))
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.handle_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x10:
            break

    for _ in range(5):
        r = bb.rx(3000)
        if r is None: break
        bb.handle_seq(r)

    return jl_socket

def jl_cmd_pkt(sock, cmd, unknown=0, data_size=0):
    return struct.pack('<HHBBH', sock, 8, cmd, unknown, data_size)

def jl_data_pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def wait_for_seq(bb, timeout=5000):
    for _ in range(20):
        r = bb.rx(timeout)
        if r is None: return False
        if is_seq_pkt(r):
            bb.handle_seq(r)
            return True
    return False

def jl_recv_on_sock(bb, jl_socket, timeout=10000):
    """Receive a packet on the JL socket, handling interleaved control."""
    for _ in range(50):
        r = bb.rx(timeout)
        if r is None: return None
        if is_seq_pkt(r):
            bb.handle_seq(r)
            continue
        sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
        if sock == 0: continue
        if sock == jl_socket:
            return r
    return None

def jl_single_cmd(bb, jl_socket, cmd):
    """Send a single JL command (no data part), return response cmd byte."""
    bb.tx(jl_cmd_pkt(jl_socket, cmd))
    r = jl_recv_on_sock(bb, jl_socket)
    if r and len(r) > 4:
        return r[4]
    return -1

def jl_two_part(bb, jl_socket, cmd, unknown, data):
    """Send a two-part JL command (cmd + data with seq in between), return response cmd byte."""
    bb.tx(jl_cmd_pkt(jl_socket, cmd, unknown, len(data)))
    wait_for_seq(bb)
    bb.tx(jl_data_pkt(jl_socket, data))
    r = jl_recv_on_sock(bb, jl_socket)
    if r and len(r) > 4:
        return r[4]
    return -1


HEX_RE = re.compile(r'([0-9a-fA-F]{2} ){3,}')

def main():
    print("BB 9900 Event Log Reader", flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    print("Opening JavaLoader mode...", flush=True)
    jl_socket = open_javaloader(bb)
    print("Connected (socket=%d)" % jl_socket, flush=True)

    # Hello
    resp = jl_single_cmd(bb, jl_socket, 0x64)
    if resp != 0x65:
        sys.exit("Hello failed: 0x%02x" % resp)

    # SetUnknown1
    jl_two_part(bb, jl_socket, 0x70, 0, b'\x00')

    # GET_LOG (0x73) — single cmd → ACK
    print("Requesting event log...", flush=True)
    resp = jl_single_cmd(bb, jl_socket, 0x73)
    if resp != 0x64:
        print("GET_LOG response: 0x%02x" % resp, flush=True)

    # Device now pushes a packet with the entry count
    # JLPacket format: [sock u16][size u16][JLResponse: cmd u8, unknown u8, expect u16 BE]
    r = jl_recv_on_sock(bb, jl_socket)
    if r is None or len(r) < 8:
        sys.exit("No count packet received")

    # count is at JLResponse.expect = offset 6-7 (BE u16)
    count = struct.unpack_from('>H', r, 6)[0]
    print("Log has %d entries" % count, flush=True)

    entries = []
    for i in range(count):
        # GET_LOG_ENTRY (0x74) — two-part: cmd + BE u16 index
        resp = jl_two_part(bb, jl_socket, 0x74, 0, struct.pack('>H', i))
        if resp != 0x64:
            print("Entry %d: cmd error 0x%02x" % (i, resp), flush=True)
            break

        # Device pushes a data packet with the entry
        # Format: [sock u16][size u16][entry_size BE u16][text...]
        r = jl_recv_on_sock(bb, jl_socket)
        if r is None or len(r) < 6:
            print("Entry %d: no data" % i, flush=True)
            break

        # entry_size at offset 4 (BE u16), text starts at offset 6
        entry_size = struct.unpack_from('>H', r, 4)[0]
        text_data = r[6:6 + entry_size] if len(r) >= 6 + entry_size else r[6:]
        try:
            text = text_data.decode('utf-8', errors='replace').rstrip('\x00')
        except:
            text = text_data.hex()
        entries.append(text)

        if (i + 1) % 100 == 0:
            print("  Read %d/%d..." % (i + 1, count), flush=True)

    # Goodbye
    jl_single_cmd(bb, jl_socket, 0x8D)

    print("\n" + "=" * 60, flush=True)
    print("Event log: %d entries read" % len(entries), flush=True)
    print("=" * 60, flush=True)

    # Filter and print — look for nvshack entries
    # Event log entry format: guid:0x... time:0x... severity:N type:N app:NAME data:TEXT
    # NvsHack uses tags like CLS1:, FS1:, NET:, CA:, INT:, LOW:, DEV:, DONE:
    nvshack_entries = []
    for i, entry in enumerate(entries):
        if HEX_RE.search(entry):
            entry = HEX_RE.sub('[hex]', entry)
        if 'nvshack' in entry.lower() or 'NvsHack' in entry or 'NVS' in entry or 'app:NvsHack' in entry:
            nvshack_entries.append((i, entry))
        elif 'guid:0xBB99DEAD' in entry:
            nvshack_entries.append((i, entry))

    if nvshack_entries:
        print("\n--- nvshack results ---", flush=True)
        for i, entry in nvshack_entries:
            print("[%d] %s" % (i, entry), flush=True)
    else:
        print("\n--- All entries (no nvshack filter match) ---", flush=True)
        for i, entry in enumerate(entries[-50:]):  # last 50
            idx = len(entries) - 50 + i if len(entries) > 50 else i
            print("[%d] %s" % (idx, entry), flush=True)

    bb.drain(1000)


if __name__ == '__main__':
    main()
