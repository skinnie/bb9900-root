#!/usr/bin/env python3 -u
"""Scan all 256 JL (JavaLoader) opcodes using Barry protocol.

Implements the full Barry HELLO + socket open handshake, then sends
each opcode 0x00-0xFF to find hidden handlers.

Protocol decoded from bjavaloader -v deviceinfo:
1. HELLO (type=1) on socket 0xFF
2. SELECT_MODE (type=5) for modes 0-6
3. OPEN_SOCKET (type=7) with name "RIM_JavaLoader"
4. JL commands on the opened socket
"""
import usb.core, struct, time, os, sys

VID = 0x0FCA
PID = 0x8004

def find_device():
    d = usb.core.find(idVendor=VID, idProduct=PID)
    if not d:
        return None
    for intf in [0, 1]:
        try:
            if d.is_kernel_driver_active(intf):
                d.detach_kernel_driver(intf)
        except: pass
    try: d.set_configuration()
    except: pass
    return d

def pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

class BarryConnection:
    def __init__(self, dev):
        self.dev = dev
        self.EP_OUT = 0x02
        self.EP_IN = 0x82
        self.jl_socket = None

    def tx(self, data):
        self.dev.write(self.EP_OUT, data, timeout=2000)

    def rx(self, timeout=2000):
        try:
            return bytes(self.dev.read(self.EP_IN, 0x10000, timeout=timeout))
        except usb.core.USBTimeoutError:
            return None
        except usb.core.USBError:
            return None

    def rx_all(self, timeout=1000, count=10):
        """Read all available packets."""
        pkts = []
        for _ in range(count):
            r = self.rx(timeout)
            if r is None:
                break
            pkts.append(r)
            timeout = 200  # shorter timeout for subsequent reads
        return pkts

    def hello(self):
        """Send HELLO, receive HELLO_ACK."""
        challenge = os.urandom(8)
        # socket=0, size=16, type=1, socket_field=0xFF, unused=0x0000
        hello = struct.pack('<HH', 0, 16) + bytes([0x01, 0xFF, 0x00, 0x00]) + challenge
        self.tx(hello)
        time.sleep(0.3)
        r = self.rx(2000)
        if r and len(r) >= 16 and r[4] == 0x02:
            print(f'  HELLO_ACK: {r.hex()[:40]}')
            return True
        print(f'  HELLO failed: {r.hex() if r else "timeout"}')
        return False

    def select_mode(self, mode_idx, mode_type, extra=b''):
        """SELECT_MODE (type=5) for a specific mode."""
        data = bytes([0x05, 0xFF, 0x00, mode_idx])
        data += struct.pack('<HH', len(extra) + 4, mode_type)
        data += extra
        self.tx(struct.pack('<HH', 0, 4 + len(data)) + data)
        time.sleep(0.2)
        return self.rx_all(500, 3)

    def open_socket(self, name):
        """OPEN_SOCKET (type=7) to open a named socket."""
        name_bytes = name.encode('ascii') + b'\x00'
        # Pad to 16 bytes for alignment (like Barry does)
        while len(name_bytes) < 16:
            name_bytes += b'\x00'
        data = bytes([0x07, 0xFF, 0x00, 0x07]) + name_bytes
        self.tx(struct.pack('<HH', 0, 4 + len(data)) + data)
        time.sleep(0.3)
        responses = self.rx_all(1000, 5)
        for r in responses:
            if len(r) > 4 and r[4] == 0x08:  # SOCKET_OPENED
                self.jl_socket = r[5]  # socket number from response
                print(f'  Socket opened: {self.jl_socket} (name={name})')
                return True
        print(f'  Socket open failed')
        return False

    def setup(self):
        """Full Barry handshake matching bjavaloader."""
        print('=== Barry HELLO ===')
        if not self.hello():
            return False

        # Select modes 0-6 (matching bjavaloader sequence)
        print('=== SELECT_MODE ===')
        mode_configs = [
            (0, 1, b''),  # mode 0, type 1
            (1, 4, b''),  # mode 1, type 4
            (2, 2, b''),  # mode 2, type 2
            (3, 5, b''),  # mode 3, type 5
            (4, 6, b''),  # mode 4, type 6
            (5, 7, b''),  # mode 5, type 7
            (6, 8, b''),  # mode 6, type 8
        ]
        for idx, mtype, extra in mode_configs:
            resps = self.select_mode(idx, mtype, extra)
            for r in resps:
                if len(r) > 8:
                    print(f'  mode[{idx}]: {r.hex()[:60]}')

        # Open RIM_JavaLoader socket
        print('=== OPEN_SOCKET ===')
        if not self.open_socket('RIM_JavaLoader'):
            return False

        # Complete the socket setup (type 0x0A sequence)
        sock = self.jl_socket
        setup_pkt = struct.pack('<HH', 0, 8) + bytes([0x0A, sock, 0x00, 0x08])
        self.tx(setup_pkt)
        time.sleep(0.3)
        resps = self.rx_all(1000, 5)
        for r in resps:
            print(f'  setup: {r.hex()[:60]}')

        return True

    def jl_command(self, opcode, params=b'\x00\x00\x00'):
        """Send a JL command and collect responses."""
        if self.jl_socket is None:
            return None
        sock = self.jl_socket
        # JL packet: [opcode u8][params...]
        jl_data = bytes([opcode]) + params
        pkt_data = struct.pack('<HH', sock, 4 + len(jl_data)) + jl_data
        self.tx(pkt_data)
        time.sleep(0.2)
        return self.rx_all(500, 5)


def main():
    dev = find_device()
    if not dev:
        print('No device')
        return 1

    conn = BarryConnection(dev)
    if not conn.setup():
        print('Setup failed')
        return 1

    # First verify with known commands
    print('\n=== Known JL commands ===')
    for opcode, name in [(0x64, 'HELLO'), (0x70, 'DEVICE_INFO')]:
        resps = conn.jl_command(opcode)
        if resps:
            for r in resps:
                sock = struct.unpack_from('<H', r, 0)[0]
                if sock == conn.jl_socket:
                    op_resp = r[4] if len(r) > 4 else -1
                    print(f'  0x{opcode:02X} ({name}): resp=0x{op_resp:02X} len={len(r)-4} data={r[4:min(len(r),24)].hex()}')
        else:
            print(f'  0x{opcode:02X} ({name}): no response')

    # Scan ALL opcodes
    print('\n=== Full JL opcode scan ===')
    known_jl = {
        0x64: 'HELLO', 0x65: 'HELLO_ACK',
        0x66: 'HASH', 0x67: 'HASH_ACK',
        0x68: 'LOADER_OPEN', 0x69: 'LOADER_OPEN_ACK',
        0x6A: 'LOADER_CLOSE', 0x6B: 'LOADER_CLOSE_ACK',
        0x6C: 'LOADER_READ', 0x6D: 'LOADER_DATA',
        0x6E: 'LOADER_WRITE', 0x6F: 'ERROR',
        0x70: 'DEVICE_INFO', 0x71: 'DEVICE_INFO_ACK',
        0x78: 'SCREENSHOT', 0x79: 'SCREENSHOT_ACK',
        0x82: 'EVENTLOG', 0x83: 'EVENTLOG_ACK',
        0x84: 'EVENTLOG_CLEAR', 0x85: 'EVENTLOG_CLEAR_ACK',
        0x86: 'PROGRESS', 0x87: 'PROGRESS_ACK',
        0x8C: 'WIPE', 0x8D: 'WIPE_ACK',
        0x8E: 'RESET_FACTORY', 0x8F: 'RESET_FACTORY_ACK',
        0x90: 'SAVE_MODULE', 0x91: 'SAVE_MODULE_ACK',
        0x92: 'NV_STORE_DUMP', 0x93: 'NV_STORE_DUMP_ACK',
        0x94: 'FORCE_ERASE', 0x95: 'FORCE_ERASE_ACK',
        0x96: 'GET_DIRECTORY', 0x97: 'DIR_ENTRY',
        0x98: 'LOG_STACK', 0x99: 'LOG_STACK_ACK',
        0x9A: 'BORK', 0x9B: 'BORK_ACK',
        0x9C: 'GET_FUSES', 0x9D: 'FUSES_DATA',
    }

    interesting = []
    for opcode in range(0x00, 0x100):
        if opcode in (0x65, 0x67, 0x69, 0x6B, 0x6D, 0x6F, 0x71, 0x79, 0x83, 0x85,
                      0x87, 0x8D, 0x8F, 0x91, 0x93, 0x95, 0x97, 0x99, 0x9B, 0x9D):
            continue  # Skip ACK opcodes

        resps = conn.jl_command(opcode)
        handled = False
        for r in (resps or []):
            sock = struct.unpack_from('<H', r, 0)[0]
            if sock == conn.jl_socket and len(r) > 4:
                op_resp = r[4]
                if op_resp != 0x6F:  # Not ERROR
                    name = known_jl.get(opcode, f'???')
                    rname = known_jl.get(op_resp, f'0x{op_resp:02X}')
                    print(f'  0x{opcode:02X} ({name:20s}) -> 0x{op_resp:02X} ({rname}) data={r[5:min(len(r),30)].hex()}')
                    interesting.append((opcode, op_resp, r))
                    handled = True
                elif op_resp == 0x6F:
                    # ERROR response - note it but keep scanning
                    err_code = r[5] if len(r) > 5 else -1
                    name = known_jl.get(opcode, f'???')
                    if opcode in known_jl:
                        print(f'  0x{opcode:02X} ({name:20s}) -> ERROR (0x{err_code:02X})')
                    handled = True

        if not handled and opcode in known_jl:
            print(f'  0x{opcode:02X} ({known_jl[opcode]:20s}) -> no response')

    print(f'\n=== Summary: {len(interesting)} interesting responses ===')
    for opcode, resp_op, r in interesting:
        name = known_jl.get(opcode, '???')
        print(f'  0x{opcode:02X} ({name}): resp=0x{resp_op:02X} data={r[4:].hex()[:60]}')

    return 0

if __name__ == '__main__':
    sys.exit(main())
