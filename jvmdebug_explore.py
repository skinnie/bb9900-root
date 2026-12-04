#!/usr/bin/env python3
"""
Explore JVM Debug protocol on BB 9900 using correct packet format.

JVM packet on socket:
  [socket u16 LE][total_size u16 LE][cmd_size u16 BE][command u8][params...]

Where cmd_size = 1 + len(params), and total_size = 4 + 2 + 1 + len(params)
"""
import usb.core, usb.util, struct, sys, time, os

EP_OUT = 0x02; EP_IN = 0x82
seq_ctr = [0]

def next_seq():
    s = seq_ctr[0]; seq_ctr[0] = (s + 1) & 0xFF; return s

def build_ctrl(cmd, sock_num=0x00FF, payload=b''):
    s = next_seq()
    return struct.pack('<HHBHB', 0, 8 + len(payload), cmd, sock_num, s) + payload

class BB:
    def __init__(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev: sys.exit('No BB device')
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface): self.dev.detach_kernel_driver(iface)
            except: pass
        try: self.dev.set_configuration()
        except: pass
        usb.util.claim_interface(self.dev, 0)

    def tx(self, data):
        self.dev.write(EP_OUT, data, timeout=5000)

    def rx(self, t=5000):
        try:
            return bytes(self.dev.read(EP_IN, 0x10000, timeout=t))
        except: return None

    def handle_seq(self, r):
        if r and len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13:
            seq_pkt = build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0])
            self.tx(seq_pkt)
            return True
        return False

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


def negotiate(bb):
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


def open_jvmdebug(bb):
    negotiate(bb)
    bb.tx(build_ctrl(0x1B, 0x00FF, struct.pack('<I', 1)))
    for _ in range(3): bb.rx(2000)
    bb.reconnect()
    negotiate(bb)

    bb.tx(build_ctrl(0x07, 0x00FF, b'RIM_JVMDebug\x00\x00\x00\x00'))

    sock = None
    for _ in range(15):
        r = bb.rx(5000)
        if r is None: break
        if bb.handle_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            if r[4] == 0x08:
                sock = struct.unpack_from('<H', r, 5)[0]
                print(f"JVMDebug mode on socket {sock}")
                break

    if sock is None: return None

    bb.tx(build_ctrl(0x0A, sock))
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.handle_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x10:
            print("Socket opened")
            break

    # Drain
    for _ in range(5):
        r = bb.rx(2000)
        if r is None: break
        if bb.handle_seq(r): continue
        s = struct.unpack_from('<H', r, 0)[0]
        if s == sock:
            print(f"Initial: {r.hex()}")

    return sock


def jvm_simple_cmd(bb, sock, cmd):
    """Send simple JVM command: [sock LE][total LE][cmd_size BE][cmd]"""
    total = 4 + 2 + 1  # socket(2) + total_size(2) + cmd_size(2) + cmd(1)
    pkt = struct.pack('<HH', sock, total) + struct.pack('>H', 1) + bytes([cmd])
    bb.tx(pkt)


def jvm_complex_cmd(bb, sock, cmd, params):
    """Send complex JVM command with params."""
    cmd_size = 1 + len(params)
    total = 4 + 2 + 1 + len(params)
    pkt = struct.pack('<HH', sock, total) + struct.pack('>H', cmd_size) + bytes([cmd]) + params
    bb.tx(pkt)


def jvm_recv(bb, sock, timeout=5000):
    """Receive JVM response."""
    for _ in range(20):
        r = bb.rx(timeout)
        if r is None: return None
        if bb.handle_seq(r): continue
        s = struct.unpack_from('<H', r, 0)[0]
        if s == 0: continue
        if s == sock and len(r) > 4:
            return r
    return None


def main():
    bb = BB()
    sock = open_jvmdebug(bb)
    if sock is None:
        sys.exit("Failed to open JVMDebug")

    print(f"\nJVMDebug connected, socket={sock}")
    print("="*60)

    # Command map from Barry:
    cmds = [
        (0x53, "Unknown01"),
        (0x01, "Unknown02"),
        (0x06, "GetStatus"),
        (0x08, "GetThreadsList"),
        (0x40, "GetConsoleMsg"),
        (0x02, "Go"),
        (0x44, "Unknown06"),
        (0x45, "Unknown07"),
        (0x54, "Unknown08"),
        (0x33, "Unknown09"),
        (0x6f, "Unknown03"),
        (0x8a, "Unknown04"),
        (0x90, "Unknown05"),
    ]

    for cmd_byte, name in cmds:
        print(f"\n  {name} (0x{cmd_byte:02x}):", end=" ", flush=True)
        jvm_simple_cmd(bb, sock, cmd_byte)
        resp = jvm_recv(bb, sock, timeout=3000)
        if resp is None:
            print("no response")
        else:
            # Parse response: [sock LE][size LE][response_cmd][unknown][expect LE]...
            print(f"({len(resp)} bytes)")
            print(f"    hex: {resp[:min(64,len(resp))].hex()}")
            if len(resp) >= 7:
                r_sock = struct.unpack_from('<H', resp, 0)[0]
                r_size = struct.unpack_from('<H', resp, 2)[0]
                r_cmd = resp[4]
                print(f"    sock={r_sock} size={r_size} resp_cmd=0x{r_cmd:02x}")
                if len(resp) > 7:
                    print(f"    data: {resp[5:min(48,len(resp))].hex()}")

    # Try GetModulesList (0x8d) with id=0
    print(f"\n  GetModulesList (0x8d) id=0:", flush=True)
    jvm_complex_cmd(bb, sock, 0x8d, struct.pack('>I', 0))
    resp = jvm_recv(bb, sock, timeout=5000)
    if resp is None:
        print("    no response")
    else:
        print(f"    ({len(resp)} bytes) {resp[:min(64,len(resp))].hex()}")
        # Read continuation packets
        while True:
            r2 = jvm_recv(bb, sock, timeout=3000)
            if r2 is None: break
            print(f"    +({len(r2)} bytes) {r2[:min(64,len(r2))].hex()}")


if __name__ == '__main__':
    main()
