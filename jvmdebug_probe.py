#!/usr/bin/env python3
"""
Probe JVM Debug mode on BB 9900.
Try RIM_JVMDebug to get JDWP/debug access to bypass signing.
Also try other undocumented modes.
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


def try_mode(bb, mode_name):
    """Try to select a USB mode and see what happens."""
    print(f"\n{'='*50}")
    print(f"Trying mode: '{mode_name}'")
    print(f"{'='*50}")

    # Full handshake
    negotiate(bb)
    bb.tx(build_ctrl(0x1B, 0x00FF, struct.pack('<I', 1)))
    for _ in range(3): bb.rx(2000)
    bb.reconnect()
    negotiate(bb)

    # Select mode
    payload = mode_name.encode('ascii')[:16].ljust(16, b'\x00')
    bb.tx(build_ctrl(0x07, 0x00FF, payload))

    for _ in range(15):
        r = bb.rx(5000)
        if r is None:
            print("  Timeout waiting for mode response")
            break
        if bb.handle_seq(r): continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            cmd = r[4]
            if cmd == 0x08:  # MODE_SELECTED
                sock = struct.unpack_from('<H', r, 5)[0]
                print(f"  *** MODE ACCEPTED! socket={sock} ***")
                # Try opening the socket
                bb.tx(build_ctrl(0x0A, sock))
                for _ in range(10):
                    r2 = bb.rx(5000)
                    if r2 is None: break
                    if bb.handle_seq(r2): continue
                    if len(r2) >= 8 and r2[0] == 0 and r2[1] == 0:
                        c2 = r2[4]
                        if c2 == 0x10:
                            print(f"  Socket opened!")
                            # Read initial data
                            for _ in range(5):
                                r3 = bb.rx(3000)
                                if r3 is None: break
                                if bb.handle_seq(r3): continue
                                s3 = struct.unpack_from('<H', r3, 0)[0]
                                if s3 == sock:
                                    print(f"  Initial data ({len(r3)} bytes): {r3[:32].hex()}")
                            return sock
                        else:
                            print(f"  Open response: cmd=0x{c2:02x} data={r2[:16].hex()}")
                return sock
            elif cmd == 0x09:  # MODE_NOT_SELECTED
                print(f"  Mode REJECTED")
                return None
            else:
                print(f"  Response: cmd=0x{cmd:02x} data={r[:min(32,len(r))].hex()}")
    return None


def main():
    bb = BB()

    modes = [
        'RIM_JVMDebug',
        'RIM_Bypass',
        'RIM_GPRS_ByteStream',
        'RIM_JavaLoader',  # known good, baseline
    ]

    if len(sys.argv) > 1:
        modes = sys.argv[1:]

    for mode in modes:
        try:
            result = try_mode(bb, mode)
            if result is not None:
                print(f"\n  Mode '{mode}' worked on socket {result}")
        except Exception as e:
            print(f"  Error: {e}")
            bb.reconnect()
            time.sleep(1)


if __name__ == '__main__':
    main()
