#!/usr/bin/env python3
"""Get JVM module list and scan all debug commands."""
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
            self.tx(build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0]))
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
        if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x08:
            sock = struct.unpack_from('<H', r, 5)[0]
            break
    if sock is None: return None
    bb.tx(build_ctrl(0x0A, sock))
    for _ in range(10):
        r = bb.rx(5000)
        if r is None: break
        if bb.handle_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x10: break
    for _ in range(5):
        r = bb.rx(2000)
        if r is None: break
        bb.handle_seq(r)
    return sock


def jvm_cmd(bb, sock, cmd, params=b''):
    """Send JVM command and collect all response packets."""
    if params:
        cmd_size = 1 + len(params)
        total = 4 + 2 + 1 + len(params)
        pkt = struct.pack('<HH', sock, total) + struct.pack('>H', cmd_size) + bytes([cmd]) + params
    else:
        pkt = struct.pack('<HH', sock, 7) + struct.pack('>H', 1) + bytes([cmd])
    bb.tx(pkt)

    packets = []
    for _ in range(50):
        r = bb.rx(3000 if not packets else 1500)
        if r is None: break
        if bb.handle_seq(r): continue
        s = struct.unpack_from('<H', r, 0)[0]
        if s == 0: continue
        if s == sock:
            packets.append(r)
    return packets


def main():
    bb = BB()
    sock = open_jvmdebug(bb)
    if sock is None:
        sys.exit("Failed to open JVMDebug")
    print(f"JVMDebug socket={sock}\n")

    # 1. Module list
    print("=== Module List (0x8d) ===")
    pkts = jvm_cmd(bb, sock, 0x8d, struct.pack('>I', 0))

    # Find the largest packet — it contains the actual module data
    module_data = b''
    for p in pkts:
        if len(p) > 20:  # module data is in the big packets
            module_data += p[4:]  # skip socket+size header

    # Parse: entries are [id u32 BE][uniqueId u32 BE][namesize u16 BE][name...]
    offset = 0
    modules = []
    # Skip initial bytes that might be a count
    if len(module_data) >= 4:
        # Try to find first valid module entry
        for start in range(0, min(8, len(module_data))):
            test_offset = start
            if test_offset + 10 <= len(module_data):
                ns = struct.unpack_from('>H', module_data, test_offset + 8)[0]
                if 5 < ns < 100 and test_offset + 10 + ns <= len(module_data):
                    name = module_data[test_offset + 10:test_offset + 10 + ns]
                    if all(0x20 <= b < 0x7f for b in name):
                        offset = start
                        break

    while offset + 10 <= len(module_data):
        mod_id = struct.unpack_from('>I', module_data, offset)[0]
        unique_id = struct.unpack_from('>I', module_data, offset + 4)[0]
        name_size = struct.unpack_from('>H', module_data, offset + 8)[0]
        if name_size == 0 or name_size > 200 or offset + 10 + name_size > len(module_data):
            break
        name = module_data[offset + 10:offset + 10 + name_size].decode('ascii', errors='replace')
        if not all(0x20 <= ord(c) < 0x7f for c in name):
            break
        modules.append((mod_id, unique_id, name))
        offset += 10 + name_size

    print(f"Found {len(modules)} modules:")
    for mid, uid, name in modules:
        flag = " <<<" if "nvshack" in name.lower() else ""
        print(f"  0x{mid:08x} 0x{uid:08x} {name}{flag}")

    if not modules:
        print(f"  Raw packets: {len(pkts)}")
        for i, p in enumerate(pkts):
            print(f"  pkt[{i}] ({len(p)} bytes): {p[:min(48,len(p))].hex()}")

    # 2. Console messages (0x54)
    print("\n=== Console Messages (0x54) ===")
    for _ in range(10):
        pkts = jvm_cmd(bb, sock, 0x54)
        if not pkts: break
        for p in pkts:
            if len(p) > 8:
                msg = p[6:].decode('ascii', errors='replace').strip()
                if msg:
                    print(f"  {msg}")
        if all(len(p) <= 6 for p in pkts):
            break

    # 3. Command scan
    print("\n=== Command scan (all 0x00-0xFF) ===")
    responding = []
    for cmd_byte in range(0x00, 0x100):
        if cmd_byte == 0x02: continue  # skip Go
        pkt = struct.pack('<HH', sock, 7) + struct.pack('>H', 1) + bytes([cmd_byte])
        bb.tx(pkt)
        r = bb.rx(300)
        if r is None: continue
        if bb.handle_seq(r):
            r = bb.rx(300)
        if r is not None:
            s = struct.unpack_from('<H', r, 0)[0]
            if s == sock:
                responding.append((cmd_byte, r))

    for cmd_byte, r in responding:
        print(f"  0x{cmd_byte:02x}: ({len(r)} bytes) {r[:min(40,len(r))].hex()}")


if __name__ == '__main__':
    main()
