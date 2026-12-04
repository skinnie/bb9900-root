#!/usr/bin/env python3
"""
Dump BB 9900 databases via Desktop mode with ExtProp trick.
Implements the Barry Desktop protocol from source analysis.

Flow:
1. Barry handshake + ExtProp + reconnect
2. Select "RIM Desktop" mode
3. Open socket (handle password challenge if any)
4. LoadCommandTable: send raw 10-byte cmd, parse response
5. LoadDBDB: send GetDBDB command, get database list
6. For each target DB: GetRecordStateTable, then GetRecordByIndex
"""

import os
import struct
import sys
import time
import usb.core
import usb.util

EP_OUT = 0x02
EP_IN  = 0x82
MAX_PACKET_SIZE = 0x400

seq_ctr = [0]

def next_seq():
    s = seq_ctr[0]
    seq_ctr[0] = (s + 1) & 0xFF
    return s

def build_ctrl(cmd, sock_num=0x00FF, payload=b''):
    s = next_seq()
    return struct.pack('<HHBHB', 0, 8 + len(payload), cmd, sock_num, s) + payload

def is_seq_pkt(r):
    return len(r) >= 8 and r[0] == 0 and r[1] == 0 and r[4] == 0x13


class BB:
    def __init__(self):
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev:
            sys.exit('No BB device (0x8004)')
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
            except:
                pass
        try:
            self.dev.set_configuration()
        except:
            pass
        usb.util.claim_interface(self.dev, 0)

    def tx(self, data):
        self.dev.write(EP_OUT, data, timeout=5000)

    def rx(self, t=5000):
        try:
            return bytes(self.dev.read(EP_IN, 0x10000, timeout=t))
        except:
            return None

    def reconnect(self):
        try:
            usb.util.release_interface(self.dev, 0)
        except:
            pass
        try:
            usb.util.dispose_resources(self.dev)
        except:
            pass
        time.sleep(1)
        self.dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
        if not self.dev:
            sys.exit('Device lost')
        for iface in range(2):
            try:
                if self.dev.is_kernel_driver_active(iface):
                    self.dev.detach_kernel_driver(iface)
            except:
                pass
        usb.util.claim_interface(self.dev, 0)


def negotiate_attributes(bb):
    seq_ctr[0] = 0
    bb.tx(build_ctrl(1, 0x00FF, os.urandom(8)))
    for _ in range(5):
        r = bb.rx(3000)
        if r and len(r) >= 8 and r[4] == 0x02:
            break
    for atype, bsize in [(1,0x14),(4,0x08),(5,0x04),(6,0x04),(7,0x04),(8,0x04),
                          (0xA,0x04),(0xB,0x04),(0xC,0x02),(2,0x7D0),(3,0x7D0),
                          (0xD,0x08),(0xF,0x0F),(0x10,0x01),(0x11,0x04)]:
        bb.tx(build_ctrl(5, 0x00FF, struct.pack('<HH', bsize, atype)))
        for _ in range(5):
            r = bb.rx(2000)
            if r is None or (len(r) >= 8 and r[4] == 6):
                break


class DesktopSocket:
    """Implements Barry's Desktop socket protocol with SyncSend/Receive."""

    def __init__(self, bb, sock_num):
        self.bb = bb
        self.sock = sock_num

    def sync_send(self, data):
        """Send a packet on our socket, then wait for sequence handshake.
        Barry's SyncSend: RawSend + Receive(seq) + CheckSequence."""
        # Overwrite socket field in the packet
        pkt = struct.pack('<H', self.sock) + data[2:]
        self.bb.tx(pkt)

        # Wait for sequence handshake
        for _ in range(20):
            r = self.bb.rx(5000)
            if r is None:
                print("    sync_send: timeout waiting for seq")
                return
            if is_seq_pkt(r):
                # Send sequence ACK
                self.bb.tx(build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0]))
                return
            # Could be data arriving before seq (some devices do this)
            sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
            if sock == 0:
                continue
            # Buffer it? For now just note it
            print(f"    sync_send: unexpected packet during seq wait: sock={sock} cmd=0x{r[4]:02x}")

    def receive(self, timeout=5000):
        """Receive a packet on our socket, handling seq packets."""
        for _ in range(50):
            r = self.bb.rx(timeout)
            if r is None:
                return None
            if is_seq_pkt(r):
                self.bb.tx(build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0]))
                continue
            sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
            if sock == 0:
                continue
            if sock == self.sock:
                return r
        return None

    def db_packet(self, send_data):
        """Send a DB command and collect the full response.
        Implements Barry's SocketBase::Packet() logic:
        1. DBFragSend (SyncSend, with fragmentation if needed)
        2. Receive responses: handle seq, DB_DATA(0x40), DB_FRAGMENTED(0x60), DB_DONE(0x41)
        Returns list of response packets."""
        self.sync_send(send_data)

        responses = []
        frag_buf = b''

        for _ in range(100):
            r = self.receive(timeout=10000)
            if r is None:
                print("    db_packet: timeout")
                break

            cmd = r[4] if len(r) > 4 else -1

            if cmd == 0x40:  # SB_COMMAND_DB_DATA
                if frag_buf:
                    # Append last fragment to accumulated data
                    responses.append(frag_buf + r[5:])
                    frag_buf = b''
                else:
                    responses.append(r)
                break  # done for this round

            elif cmd == 0x60:  # SB_COMMAND_DB_FRAGMENTED
                # Accumulate fragment
                if not frag_buf:
                    frag_buf = r
                else:
                    # Barry: AppendFragment - append from offset 5 (after header+tableCmd)
                    frag_buf += r[6:]  # skip socket+size+cmd+tableCmd

            elif cmd == 0x41:  # SB_COMMAND_DB_DONE
                responses.append(r)
                break

            else:
                print(f"    db_packet: unexpected cmd 0x{cmd:02x} ({len(r)}B)")
                responses.append(r)
                break

        return responses

    def next_record(self):
        """Receive next record (Barry's NextRecord - just a receive)."""
        return self.receive(timeout=10000)


def barry_init(bb):
    negotiate_attributes(bb)
    bb.tx(build_ctrl(0x1B, 0x00FF, struct.pack('<I', 1)))
    for _ in range(3):
        bb.rx(2000)
    bb.reconnect()
    negotiate_attributes(bb)
    print("  Barry handshake + ExtProp done")


def select_desktop(bb):
    bb.tx(build_ctrl(0x07, 0x00FF, b'RIM Desktop\x00\x00\x00\x00\x00'))
    desktop_sock = None
    for _ in range(20):
        r = bb.rx(5000)
        if r is None:
            break
        if is_seq_pkt(r):
            bb.tx(build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0]))
            continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            if r[4] == 0x08:
                desktop_sock = struct.unpack_from('<H', r, 5)[0]
                print(f"  Desktop mode accepted, socket={desktop_sock}")
                break
            elif r[4] == 0x09:
                sys.exit("Desktop mode REJECTED")
    if desktop_sock is None:
        sys.exit("No mode response")
    return desktop_sock


def open_socket(bb, sock_num):
    """Open socket + handle password challenge + wait for mode sequence."""
    bb.tx(build_ctrl(0x0A, sock_num))

    password_challenge = False
    opened = False
    mode_seq_seen = False

    for _ in range(20):
        r = bb.rx(5000)
        if r is None:
            break
        if is_seq_pkt(r):
            bb.tx(build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0]))
            mode_seq_seen = True
            continue
        if len(r) >= 8 and r[0] == 0 and r[1] == 0:
            cmd = r[4]
            if cmd == 0x10:  # OPENED_SOCKET
                opened = True
                print(f"  Socket {sock_num} opened")
                break
            elif cmd == 0x0e:  # PASSWORD_CHALLENGE
                print("  Password challenge! (device has password set)")
                return False
            elif cmd == 0x0b:  # CLOSE_SOCKET
                print("  Socket closed by device (try again)")
                return False

    if not opened:
        return False

    # Wait for mode sequence packet if not seen yet
    if not mode_seq_seen:
        for _ in range(5):
            r = bb.rx(3000)
            if r is None:
                break
            if is_seq_pkt(r):
                bb.tx(build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0]))
                mode_seq_seen = True
                break

    # Drain any remaining socket-0 packets
    for _ in range(3):
        r = bb.rx(500)
        if r is None:
            break
        if is_seq_pkt(r):
            bb.tx(build_ctrl(0x13, struct.unpack_from('<H', r, 5)[0]))

    return True


def load_command_table(ds):
    """Load the Desktop command table.
    Barry sends: { 6, 0, 0x0a, 0, 0x40, 0, 0, 1, 0, 0 }
    Format: [socket u16][size=10 u16][cmd=0x40][tableCmd=0x00][operation=0x00][dbId=0x0001 LE]
    The socket field gets overwritten by sync_send."""
    raw = bytes([0x06, 0x00, 0x0a, 0x00, 0x40, 0x00, 0x00, 0x01, 0x00, 0x00])
    print("  Loading command table...")

    responses = ds.db_packet(raw)

    # Parse command table from responses
    # The response contains CommandTableField entries starting at offset 6
    # Each field: [size u16 LE][name string]
    table_cmd = None
    for resp in responses:
        cmd = resp[4] if len(resp) > 4 else -1
        if cmd == 0x40 and len(resp) > 6:  # DB_DATA
            # Parse command table: [socket 2][size 2][cmd=0x40][tableCmd][data...]
            # The data contains CommandTableField entries
            data = resp[6:]  # skip socket+size+cmd+tableCmd
            print(f"  Command table ({len(data)}B): {data[:60].hex()}")
            # Parse fields: each is [size u16 LE][name chars]
            offset = 0
            entries = []
            while offset + 2 < len(data):
                field_size = struct.unpack_from('<H', data, offset)[0]
                if field_size == 0 or offset + 2 + field_size > len(data):
                    break
                name = data[offset + 2:offset + 2 + field_size].decode('ascii', errors='replace').rstrip('\x00')
                entries.append(name)
                offset += 2 + field_size
            print(f"  Commands: {entries}")
            # Find "Database Access" and get its command byte
            # Actually, the command table maps command names to their tableCmd bytes
            # From Barry: CommandTableField = [size u16 BE][name]
            # Hmm, the parsing might need to be different...

        elif cmd == 0x41:  # DB_DONE
            print("  Command table done")

    # Also read continuation packets until DB_DONE
    for _ in range(10):
        r = ds.next_record()
        if r is None:
            break
        cmd = r[4] if len(r) > 4 else -1
        if cmd == 0x41:  # DB_DONE
            print("  Command table complete (DB_DONE)")
            break
        elif cmd == 0x40:  # More DB_DATA
            data = r[6:]
            print(f"  More cmd table data ({len(data)}B): {data[:60].hex()}")

    return responses


def build_db_cmd(table_cmd, operation, db_id=0):
    """Build a DB command packet.
    Format: [socket u16][size u16][cmd=0x40][tableCmd u8][operation u8][dbId u16 LE]"""
    size = 9 if db_id > 0 else 7
    if db_id > 0:
        return struct.pack('<HHBBHH', 0, size, 0x40, table_cmd, operation, db_id)
    else:
        return struct.pack('<HHBBH', 0, size, 0x40, table_cmd, operation)


def main():
    print("BB 9900 Database Dumper v2")
    print("=" * 60)

    bb = BB()
    print("Opening Desktop mode...")
    barry_init(bb)

    sock_num = select_desktop(bb)
    if not open_socket(bb, sock_num):
        sys.exit("Failed to open socket")

    ds = DesktopSocket(bb, sock_num)

    # Step 1: Load command table
    ct_responses = load_command_table(ds)

    # Step 2: Try to load DBDB (database list)
    # From Barry: GetDBDB uses tableCmd from command table + operation SB_DBOP_OLD_GET_DBDB (0x4c)
    # We need to know the tableCmd from the command table
    # For now, try common values: 0x00, 0x0a, etc.
    print("\n  Loading database list (DBDB)...")

    # Try tableCmd values that Barry commonly sees
    for tc in [0x00, 0x0a, 0x01, 0x02, 0x40]:
        pkt = build_db_cmd(tc, 0x4c)  # SB_DBOP_OLD_GET_DBDB
        print(f"  Trying tableCmd=0x{tc:02x}...")
        responses = ds.db_packet(pkt)
        for r in responses:
            cmd = r[4] if len(r) > 4 else -1
            if cmd == 0x40:
                print(f"  DBDB response! ({len(r)}B)")
                data = r[6:]
                print(f"  Raw: {data[:100].hex()}")
                # Try to parse database names
                # OldDBDBRecord: [count u16 LE][fields...]
                # Each OldDBDBField: [dbNumber u16 LE][dbRecordCount u8 u8 u8 u8][name string...]
                break
            elif cmd == 0x41:
                print(f"  DB_DONE (no data)")

        # Read continuation
        for _ in range(10):
            r = ds.next_record()
            if r is None:
                break
            cmd = r[4] if len(r) > 4 else -1
            if cmd == 0x41:
                break
            if cmd == 0x40:
                data = r[6:]
                print(f"  DBDB continuation ({len(data)}B): {data[:100].hex()}")

    print("\nDone")


if __name__ == '__main__':
    main()
