#!/usr/bin/env python3 -Iu
"""Load a COD file onto BB 9900 via raw JavaLoader protocol.

Does the ExtProp trick, selects JavaLoader mode, opens the socket
assigned by the device, then loads the COD using the JL protocol.

Wire format (Barry's struct Packet):
  [socket u16 LE][size u16 LE][command u8][SocketCommand...]
  SocketCommand = [socket u16 LE][sequence u8][payload...]

JL data (on the opened socket):
  [socket u16 LE][size u16 LE][JLCommand...]
  JLCommand = [cmd u8][unknown u8][data_size u16 LE]
  JLData    = [socket u16 LE][total u16 LE][raw...]
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82
MAX_DATA_SIZE = 0x07F8

DEBUG = True

seq_ctr = [0]
def next_seq():
    s = seq_ctr[0]; seq_ctr[0] = (s + 1) & 0xFF; return s

def build_ctrl(cmd, sock_num=0x00FF, payload=b''):
    """Build a socket-0 control packet (Barry's Packet struct).
    Format: [socket=0 u16][size u16][cmd u8][sock_num u16 LE][seq u8][payload...]
    """
    s = next_seq()
    total = 8 + len(payload)
    return struct.pack('<HHBHB', 0, total, cmd, sock_num, s) + payload

class BB:
    def __init__(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev: sys.exit('No BB device (0x8004)')
        self.pending = []  # buffered packets
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface): self.dev.detach_kernel_driver(iface)
            except: pass
        try: self.dev.set_configuration()
        except: pass
        usb.util.claim_interface(self.dev, 0)

    def tx(self, data):
        if DEBUG and len(data) <= 32:
            print("    TX: %s" % data.hex(), flush=True)
        elif DEBUG:
            print("    TX: %s... (%d bytes)" % (data[:16].hex(), len(data)), flush=True)
        self.dev.write(EP_OUT, data, timeout=5000)

    def rx(self, t=5000):
        try:
            r = bytes(self.dev.read(EP_IN, 0x10000, timeout=t))
            if DEBUG and len(r) <= 32:
                print("    RX: %s" % r.hex(), flush=True)
            elif DEBUG:
                print("    RX: %s... (%d bytes)" % (r[:16].hex(), len(r)), flush=True)
            return r
        except: return None

    def handle_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            seq_pkt = build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0])
            self.tx(seq_pkt)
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
        if not self.dev: sys.exit('Device lost after re-enum')
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface): self.dev.detach_kernel_driver(iface)
            except: pass
        usb.util.claim_interface(self.dev, 0)


def negotiate_attributes(bb):
    """Negotiate control channel attributes with the device."""
    seq_ctr[0] = 0
    # Hello/probe
    bb.tx(build_ctrl(1, 0x00FF, os.urandom(8)))
    for _ in range(5):
        r = bb.rx(3000)
        if r and len(r) >= 8 and r[4] == 0x02: break
    # Attributes
    for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                          (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                          (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
        bb.tx(build_ctrl(5, 0x00FF, struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = bb.rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6): break


def open_javaloader(bb):
    """Do ExtProp trick, re-enumerate, select JavaLoader, open socket."""
    global DEBUG
    old_debug = DEBUG

    # Phase 1: First negotiation (quiet)
    DEBUG = False
    negotiate_attributes(bb)

    # ExtProp trick (0x1B with u32 LE = 1)
    bb.tx(build_ctrl(0x1B, 0x00FF, struct.pack('<I', 1)))
    for _ in range(3): bb.rx(2000)
    bb.reconnect()

    # Phase 2: Second negotiation
    negotiate_attributes(bb)
    DEBUG = old_debug
    print("  Attributes negotiated, ExtProp done", flush=True)

    # Select JavaLoader mode (0x07)
    # Barry: cmd=0x07, socket=SB_MODE_REQUEST_SOCKET(0x00FF), seq, then mode name
    mode_name = b'RIM_JavaLoader\x00\x00'
    bb.tx(build_ctrl(0x07, 0x00FF, mode_name))

    jl_socket = None
    for _ in range(20):
        r = bb.rx(5000)
        if r is None: break
        if bb.handle_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            cmd = r[4]
            resp_sock = struct.unpack_from('<H', r, 5)[0] if len(r) >= 7 else 0
            if cmd == 0x08:  # MODE_SELECTED
                jl_socket = resp_sock
                print("  JavaLoader mode selected, socket=%d (0x%04x)" % (jl_socket, jl_socket), flush=True)
                break
            elif cmd == 0x09:  # MODE_NOT_SELECTED
                print("  JavaLoader mode REJECTED (0x09)", flush=True)
                return None
    if jl_socket is None:
        print("  JavaLoader mode timeout", flush=True)
        return None

    # Open socket (0x0A) — just the socket number, no extra payload
    bb.tx(build_ctrl(0x0A, jl_socket))
    opened = False
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.handle_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            cmd = r[4]
            if cmd == 0x10:  # OPENED_SOCKET
                resp_sock = struct.unpack_from('<H', r, 5)[0] if len(r) >= 7 else 0
                print("  Socket opened (confirmed socket=%d)" % resp_sock, flush=True)
                opened = True
                break
            elif cmd == 0x11:  # PASSWORD_CHALLENGE?
                print("  Password challenge! (not supported)", flush=True)
                return None

    if not opened:
        print("  Socket open failed", flush=True)
        return None

    # Wait for sequence packet if not seen
    for _ in range(5):
        r = bb.rx(3000)
        if r is None: break
        if bb.handle_seq(r): continue
        # Could be the initial JL data or sequence
        sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
        if sock == jl_socket and len(r) > 4:
            print("  Initial JL data: %s" % r[:min(16,len(r))].hex(), flush=True)
            break

    return jl_socket


def jl_cmd_pkt(sock, cmd, unknown=0, data_size=0):
    """JLCommand: [socket u16 LE][size=8 u16 LE][cmd u8][unknown u8][data_size u16 LE]"""
    return struct.pack('<HHBBH', sock, 8, cmd, unknown, data_size)

def jl_data_pkt(sock, data):
    """JLData: [socket u16 LE][total u16 LE][raw data]"""
    return struct.pack('<HH', sock, 4 + len(data)) + data

def is_seq_pkt(r):
    """Check if packet is a sequence handshake (socket=0, size=12, cmd=0x13)."""
    return (len(r) == 12 and r[0] == 0 and r[1] == 0 and r[4] == 0x13)

def wait_for_seq(bb, timeout=5000):
    """Wait for and respond to a sequence handshake packet. Buffer non-seq packets."""
    for _ in range(20):
        r = bb.rx(timeout)
        if r is None: return False
        if is_seq_pkt(r):
            bb.handle_seq(r)
            return True
        sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
        if sock == 0:
            continue  # skip socket-0 control/ack packets
        bb.pending.append(r)  # buffer JL-socket packets
    return False

def jl_recv(bb, jl_socket, timeout=10000):
    """Receive a JL response on the opened socket, handling interleaved control."""
    # Check buffered packets first
    for i, r in enumerate(bb.pending):
        sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
        if sock == jl_socket and len(r) > 4:
            bb.pending.pop(i)
            return (r[4], r[5:] if len(r) > 5 else b'')
    for _ in range(50):
        r = bb.rx(timeout)
        if r is None: return (-1, b'')
        if is_seq_pkt(r):
            bb.handle_seq(r)
            continue
        sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
        if sock == 0:
            continue  # skip other socket-0 control/ack packets
        if sock == jl_socket and len(r) > 4:
            return (r[4], r[5:] if len(r) > 5 else b'')
    return (-1, b'')


def load_cod(bb, jl_socket, cod_path):
    """Load a COD file (or every sub-COD in a ZIP-wrapped bundle) using the JL protocol."""
    global DEBUG

    with open(cod_path, 'rb') as f:
        raw = f.read()

    parts = []
    if raw[:2] == b'PK':
        print("  COD is ZIP-wrapped, extracting all sub-CODs...", flush=True)
        import zipfile, io
        zf = zipfile.ZipFile(io.BytesIO(raw))
        names = [n for n in zf.namelist() if n.lower().endswith('.cod')]
        # main part first (no -N suffix), then parts in numeric order
        def part_key(n):
            base = n.rsplit('/', 1)[-1].lower()
            stem = base[:-4]
            if '-' in stem and stem.rsplit('-', 1)[1].isdigit():
                return (stem.rsplit('-', 1)[0], int(stem.rsplit('-', 1)[1]))
            return (stem, 0)
        names.sort(key=part_key)
        for name in names:
            data = zf.read(name)
            parts.append((name, data))
            print("    %s (%d bytes)" % (name, len(data)), flush=True)
    else:
        parts.append((cod_path, raw))

    # Step 1: Hello (0x64) — expects 0x65 back
    print("  Sending Hello...", flush=True)
    bb.tx(jl_cmd_pkt(jl_socket, 0x64))
    resp_cmd, _ = jl_recv(bb, jl_socket)
    if resp_cmd != 0x65:
        print("  ERROR: Hello got 0x%02x (expected 0x65)" % resp_cmd, flush=True)
        return False
    print("  Hello ACK (0x65) received", flush=True)

    # Step 2: SetUnknown1 (0x70) — two-part: cmd, wait for seq, data
    print("  Setting Unknown1...", flush=True)
    bb.tx(jl_cmd_pkt(jl_socket, 0x70, unknown=0, data_size=1))
    wait_for_seq(bb)
    bb.tx(jl_data_pkt(jl_socket, b'\x00'))
    resp_cmd, _ = jl_recv(bb, jl_socket)
    if resp_cmd != 0x64:
        print("  Warning: SetUnknown1 got 0x%02x" % resp_cmd, flush=True)

    import time
    for pidx, (pname, cod_data) in enumerate(parts):
        print("  Part %d/%d: %s (%d bytes), magic: %s" % (
            pidx + 1, len(parts), pname, len(cod_data), cod_data[:4].hex()), flush=True)

        # Step 3: SetCodSize (0x67, unknown=1) — two-part: cmd, seq, data
        bb.tx(jl_cmd_pkt(jl_socket, 0x67, unknown=1, data_size=4))
        wait_for_seq(bb)
        bb.tx(jl_data_pkt(jl_socket, struct.pack('>I', len(cod_data))))
        resp_cmd, _ = jl_recv(bb, jl_socket)
        if resp_cmd != 0x64:
            print("  ERROR: SetCodSize got 0x%02x for %s" % (resp_cmd, pname), flush=True)
            return False

        # Step 4: Send data chunks (0x68) — each is two-part
        DEBUG = False
        offset = 0
        chunk_num = 0
        while offset < len(cod_data):
            chunk = cod_data[offset:offset + MAX_DATA_SIZE]
            bb.tx(jl_cmd_pkt(jl_socket, 0x68, unknown=0, data_size=len(chunk)))
            wait_for_seq(bb)
            bb.tx(jl_data_pkt(jl_socket, chunk))
            time.sleep(0.3)
            wait_for_seq(bb, timeout=3000)
            resp_cmd, _ = jl_recv(bb, jl_socket, timeout=20000)
            if resp_cmd == 0x03:
                print("  ERROR: NOT ENOUGH MEMORY at offset %d (%s)" % (offset, pname), flush=True)
                return False
            elif resp_cmd != 0x64:
                print("  ERROR: data chunk got 0x%02x at offset %d (%s)" % (resp_cmd, offset, pname), flush=True)
                return False

            offset += len(chunk)
            chunk_num += 1
        DEBUG = True
        print("    sent %d bytes in %d chunks" % (len(cod_data), chunk_num), flush=True)

    # Step 5: Goodbye (0x8D) — cmd only
    print("  Sending Goodbye...", flush=True)
    bb.tx(jl_cmd_pkt(jl_socket, 0x8D))
    resp_cmd, _ = jl_recv(bb, jl_socket)
    if resp_cmd == 0x78:
        print("  Device reset required — module loaded, device will restart", flush=True)
    elif resp_cmd == 0x64:
        print("  Goodbye ACK — module loaded", flush=True)
    else:
        print("  Goodbye response: 0x%02x" % resp_cmd, flush=True)

    return True


def main():
    if len(sys.argv) < 2:
        cod_path = "/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvshack/out/nvshack.cod"
    else:
        cod_path = sys.argv[1]

    if not os.path.exists(cod_path):
        sys.exit("COD not found: %s" % cod_path)

    print("JL COD Loader v2", flush=True)
    print("COD: %s" % cod_path, flush=True)
    print("=" * 60, flush=True)

    bb = BB()
    print("Opening JavaLoader mode...", flush=True)
    jl_socket = open_javaloader(bb)
    if jl_socket is None:
        sys.exit("Failed to open JavaLoader mode")

    print("\nLoading COD...", flush=True)
    ok = load_cod(bb, jl_socket, cod_path)
    if ok:
        print("\n*** SUCCESS ***", flush=True)
        print("Reboot the phone (pull battery or hold power -> Restart) so the new module registers,", flush=True)
        print("then open All Apps and tap the app icon.", flush=True)
    else:
        print("\n*** FAILED ***", flush=True)

    bb.drain(1000)


if __name__ == '__main__':
    main()
