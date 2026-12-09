#!/usr/bin/env python3
"""bb9900_root.py — BlackBerry 9900 root tool (probe + NVS + flash).

Talks to the 9900 via USB in two modes:
  * BootROM  (VID 0FCA / PID 0001) — brief window on power-up
  * OS session (VID 0FCA / PID 8004) — normal running device

Protocol derived from:
  * Barry (NetDirect/barry) — ChannelPacket framing, SELECT_MODE, JavaLoader
  * stanw47/Blackberry-9930-Research — 9930 session notes (identical chip MSM8655)
  * ivoszbg/bb-usbdl — BootROM channel0 command map
  * bblink.py (stanw47) — BB10 BootROM/RAM-loader protocol

The 9930 research (session07) found the BootROM accepts ONE command then wedges.
The 9900 may behave differently (UMTS vs CDMA radio, different firmware build).
This tool probes both paths systematically.

Root strategy:
  A. BootROM: SetMode(1), attempt password + loader upload → flash write
  B. OS session: RIM Bypass channel → loader opcodes → NVS property 0x32 = 0
  C. OS session: JavaLoader HELLO → loader opcodes (session27 addendum)

Usage:
  python3 bb9900_root.py probe          # detect which USB mode is active
  python3 bb9900_root.py bootrom        # catch 0001, full BootROM probe
  python3 bb9900_root.py channels       # enumerate all OS-session channels
  python3 bb9900_root.py bypass         # open RIM Bypass, try opcodes
  python3 bb9900_root.py jl-loader      # JavaLoader channel + loader opcodes
  python3 bb9900_root.py nvdump         # read NVS via 0x92 on each channel
  python3 bb9900_root.py info           # device info via JavaLoader
  python3 bb9900_root.py brute-bootrom  # battery-cycle loop: 1 cmd per boot

NOTE: The device must be UNLOCKED (screen on, no password prompt) for
SELECT_MODE to work. If all channels return NOT_SELECTED, unlock the phone
and replug the USB cable.
"""
import sys, os, struct, time, argparse

try:
    import usb.core, usb.util
except ImportError:
    sys.exit("pyusb required: sudo apt install python3-usb")

VID = 0x0FCA
PID_BOOTROM = 0x0001
PID_OS      = 0x8004

EP_IN  = 0x82
EP_OUT = 0x02

READ_TIMEOUT  = 2000
WRITE_TIMEOUT = 2000

# ---- BootROM channel0 commands (bb-usbdl / bblink) ----
CMD_PING            = 0x01
CMD_PING_REPLY      = 0x02
CMD_REBOOT          = 0x03
CMD_REBOOT_REPLY    = 0x04
CMD_GET_VAR         = 0x05
CMD_GET_VAR_REPLY   = 0x06
CMD_SET_MODE        = 0x07
CMD_SET_MODE_OK     = 0x08
CMD_SET_MODE_FAIL   = 0x09
CMD_GET_PASS_INFO   = 0x0A
CMD_PASS_INFO_REPLY = 0x0E
CMD_SEND_PASSWORD   = 0x0F
CMD_PASS_CORRECT    = 0x10
CMD_SEQUENCE_HANDSHAKE = 0x13

# ---- Classic socket protocol commands (Barry) ----
SB_SELECT_MODE    = 0x07
SB_MODE_SELECTED  = 0x08
SB_MODE_NOT_SEL   = 0x09
SB_OPEN_SOCKET    = 0x0A
SB_OPENED_SOCKET  = 0x10

# ---- JavaLoader commands (Barry) ----
JL_HELLO        = 0x64
JL_HELLO_ACK    = 0x65
JL_DEVICE_INFO  = 0x71
JL_OS_METRICS   = 0x78
JL_BOOT_METRICS = 0x79
JL_GET_DIR      = 0x6D
JL_SET_DEBUG    = 0x70

# ---- Loader opcodes (Loader.exe, session24/27) ----
LDR_NV_STORE_DUMP     = 0x92
LDR_DELETE_PERSIST     = 0x11
LDR_RESET_FACTORY      = 0x91
LDR_RECOVER_FLASH      = 0x89
LDR_BORK               = 0x9A
LDR_ACTIVATE_WAFS      = 0x8F

BOOT_MODES = ['RIM REINIT', 'RIM-BootLoader', 'RIM-RAMLoader', 'RIM UPL', 'RIM-BootNUKE']

CHANNEL_NAMES = [
    'RIM Desktop', 'RIM_JavaLoader', 'RIM_JVMDebug', 'RIM Bypass',
    'RIM_UsbSerData', 'RIM_UsbSerCtrl',
    'DesktopMgr', 'RIMDeviceConfig', 'RIMDeviceFileAccess',
    'BlackBerry_Backup', 'BBPIN',
]


def p16(v): return struct.pack('<H', v)
def p32(v): return struct.pack('<I', v)
def u16(d): return struct.unpack('<H', d[:2])[0]
def u32(d): return struct.unpack('<I', d[:4])[0]


class BB9900:
    def __init__(self, verbose=True):
        self.dev = None
        self.pid = 0
        self.verbose = verbose
        self.seq = 0
        self.ch0_mode = 0xFF
        self.ch0_pktnum = 0

    def log(self, msg):
        if self.verbose:
            print(msg)

    # ---- USB connection ----

    def find_device(self):
        for pid in (PID_OS, PID_BOOTROM):
            d = usb.core.find(idVendor=VID, idProduct=pid)
            if d is not None:
                return d, pid
        return None, 0

    def open(self, target_pid=None, timeout=15):
        self.close()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if target_pid:
                d = usb.core.find(idVendor=VID, idProduct=target_pid)
                pid = target_pid
            else:
                d, pid = self.find_device()
            if d is not None:
                try:
                    d.set_configuration()
                except Exception:
                    pass
                try:
                    if d.is_kernel_driver_active(0):
                        d.detach_kernel_driver(0)
                except Exception:
                    pass
                try:
                    usb.util.claim_interface(d, 0)
                except usb.core.USBError:
                    try:
                        usb.util.dispose_resources(d)
                        d.reset()
                        time.sleep(0.5)
                        usb.util.claim_interface(d, 0)
                    except Exception:
                        time.sleep(0.5)
                        continue
                self.dev = d
                self.pid = pid
                self.seq = 0
                self.ch0_mode = 0xFF
                self.ch0_pktnum = 0
                return True
            time.sleep(0.2)
        return False

    def close(self):
        if self.dev:
            try:
                usb.util.release_interface(self.dev, 0)
            except Exception:
                pass
            self.dev = None
            self.pid = 0

    def tx(self, data, tag=''):
        if self.verbose:
            print("  TX[%s] %s" % (tag, data.hex()))
        self.dev.write(EP_OUT, data, timeout=WRITE_TIMEOUT)

    def rx(self, tag='', timeout=READ_TIMEOUT):
        try:
            raw = bytes(self.dev.read(EP_IN, 0x10000, timeout=timeout))
            if self.verbose:
                disp = raw.hex() if len(raw) <= 128 else raw[:128].hex() + '...'
                print("  RX[%s] %s (%d bytes)" % (tag, disp, len(raw)))
            return raw
        except usb.core.USBTimeoutError:
            if self.verbose:
                print("  RX[%s] timeout" % tag)
            return None

    def rx_sock(self, want_sock, tag='', timeout=5000, max_reads=20):
        """Read until a packet on want_sock arrives, skipping others."""
        for _ in range(max_reads):
            r = self.rx(tag, timeout)
            if r is None:
                return None
            if len(r) >= 2 and struct.unpack_from('<H', r, 0)[0] == want_sock:
                return r
        return None

    def drain(self, timeout=200):
        try:
            self.dev.read(EP_IN, 0x10000, timeout=timeout)
        except Exception:
            pass

    def clear_halt(self):
        try:
            self.dev.clear_halt(EP_IN)
            self.dev.clear_halt(EP_OUT)
        except Exception:
            pass

    # ---- Barry-style OS session initialization ----
    # Barry sends: Intro (Ping) → FETCH_ATTRIBUTE × N → then SELECT_MODE works.
    # Without this handshake, SELECT_MODE returns NOT_SELECTED on BBOS 7.x.

    INTRO_PACKET = bytes([
        0x00, 0x00, 0x10, 0x00, 0x01, 0xff, 0x00, 0x00,
        0xa8, 0x18, 0xda, 0x8d, 0x6c, 0x02, 0x00, 0x00
    ])

    def os_init(self):
        """Full Barry-style initialization: intro + attribute fetches.
        Must be called before select_mode() on the OS session."""
        # Step 1: Intro (Ping)
        self.drain(100)
        self.tx(self.INTRO_PACKET, 'intro')
        r = self.rx('intro', timeout=1000)
        if r is None:
            self.log("  Intro failed, trying ClearHalt + retry")
            self.clear_halt()
            self.drain(100)
            self.tx(self.INTRO_PACKET, 'intro-retry')
            r = self.rx('intro-retry', timeout=1000)
        if r is None:
            self.log("  Intro still failed")
            return False

        # Step 2: FETCH_ATTRIBUTE (cmd 0x05) for initial unknown (obj 0x14, attr 0x01)
        self.fetch_attribute(0x14, 0x01)

        # Step 3: FETCH_ATTRIBUTE for PIN (obj 0x08, attr 0x04)
        r = self.fetch_attribute(0x08, 0x04)
        if r and len(r) > 12:
            pin_offset = 12
            if len(r) > pin_offset + 4:
                pin = u32(r[pin_offset:pin_offset + 4])
                self.log("    PIN: %08X" % pin)

        # Step 4: FETCH_ATTRIBUTE for description (obj 0x08, attr 0x02)
        self.fetch_attribute(0x08, 0x02)

        # Step 5: Unknown attributes (obj 0x04, attrs 5-8)
        for attr in range(5, 9):
            self.fetch_attribute(0x04, attr)

        self.log("  OS init complete")
        return True

    def fetch_attribute(self, obj_id, attr_id):
        """Send FETCH_ATTRIBUTE (cmd 0x05) on socket 0."""
        data = p16(1024) + p16(obj_id) + p16(attr_id)
        pkt = self.sock_pkt(0, 0x05, data)
        self.tx(pkt, 'fetch:%02X/%02X' % (obj_id, attr_id))
        r = self.rx('fetch', timeout=1000)
        # Handle sequence handshake
        if r and len(r) >= 5 and r[4] == CMD_SEQUENCE_HANDSHAKE:
            self.seq = 0
            r = self.rx('fetch-data', timeout=1000)
        return r

    # ---- BootROM channel0 (bb-usbdl / bblink framing) ----

    def ch0_send(self, cmd, data=b''):
        pkt = (p16(0) +
               p16(len(data) + 8) +
               bytes([cmd, self.ch0_mode & 0xFF]) +
               struct.pack('>H', self.ch0_pktnum) +
               data)
        self.tx(pkt, 'ch0:0x%02X' % cmd)

    def ch0_recv(self, tag='ch0'):
        raw = self.rx(tag, timeout=3000)
        if raw and len(raw) >= 8:
            rcmd = raw[4]
            rmode = raw[5]
            self.ch0_mode = rmode
            payload = raw[8:] if len(raw) > 8 else b''
            return rcmd, rmode, payload
        return None, None, b''

    def ch0_exchange(self, cmd, data=b''):
        self.ch0_send(cmd, data)
        self.ch0_pktnum = (self.ch0_pktnum + 1) & 0xFFFF
        return self.ch0_recv()

    def bootrom_set_mode(self, mode_idx):
        name = BOOT_MODES[mode_idx].encode('ascii')[:16]
        data = name.ljust(16, b'\x00') + b'\x01'
        return self.ch0_exchange(CMD_SET_MODE, data)

    def bootrom_ping(self):
        data = bytes([0x14, 0x05, 0x83, 0x19, 0, 0, 0, 0])
        return self.ch0_exchange(CMD_PING, data)

    def bootrom_get_var(self, vid, bufsize=2000):
        data = p16(bufsize) + p16(vid)
        return self.ch0_exchange(CMD_GET_VAR, data)

    def bootrom_get_pass_info(self):
        return self.ch0_exchange(CMD_GET_PASS_INFO)

    def bootrom_send_password(self, pw=b''):
        data = b'\x00\x00\x40\x00' + pw.ljust(64, b'\x00')
        return self.ch0_exchange(CMD_SEND_PASSWORD, data)

    # ---- Classic socket protocol (OS session, Barry) ----

    def sock_pkt(self, target, command, extra=b'', outer=0):
        seq = self.seq
        self.seq = (self.seq + 1) & 0xFF
        size = 8 + len(extra)
        return (struct.pack('<HHB', outer, size, command) +
                struct.pack('<H', target) + bytes([seq]) + extra)

    def jl_pkt(self, sock, command, data=b''):
        return struct.pack('<HHBBH', sock, 8 + len(data), command, 0, 0) + data

    def ch_pkt(self, sock, data):
        return struct.pack('<HH', sock, 4 + len(data)) + data

    def select_mode(self, name):
        nm = name.encode('ascii').ljust(16, b'\x00')
        self.tx(self.sock_pkt(0x00FF, SB_SELECT_MODE, nm), 'select:' + name)
        r = self.rx('select:' + name)
        if r is None:
            return None
        if len(r) >= 5 and r[4] == SB_MODE_NOT_SEL:
            self.log("    -> NOT SELECTED")
            return None
        if len(r) >= 7 and r[4] == SB_MODE_SELECTED:
            sock = struct.unpack_from('<H', r, 5)[0]
            self.log("    -> SELECTED, socket = %d" % sock)
            self.rx('select-seq', timeout=800)
            return sock
        self.log("    -> unexpected: %s" % r.hex())
        return None

    def open_socket(self, sock):
        self.tx(self.sock_pkt(sock, SB_OPEN_SOCKET), 'open:%d' % sock)
        r = self.rx('open')
        if r and len(r) >= 5 and r[4] == CMD_SEQUENCE_HANDSHAKE:
            self.seq = 0
            r = self.rx('open-cont', timeout=1000)
        if r and len(r) >= 5 and r[4] == SB_OPENED_SOCKET:
            self.log("    -> OPENED")
            return True
        self.log("    -> open failed (password?)")
        return False

    def usb_reset(self):
        try:
            self.dev.reset()
            time.sleep(0.5)
        except Exception:
            pass
        self.seq = 0

    # ---- High-level operations ----

    def drain_until(self, target_cmd, label, timeout=3000, max_pkts=10):
        """Read packets until one has the target command byte at offset 4."""
        for _ in range(max_pkts):
            r = self.rx(label, timeout=timeout)
            if r is None:
                return None
            if len(r) >= 5 and r[4] == target_cmd:
                return r
        return None

    def jl_start_stream(self, sock):
        """Full Barry StartStream: OnOpen drain + HELLO + SetUnknown1.
        Must be called after open_socket() on a JavaLoader socket."""
        self.rx('onopen', timeout=3000)

        self.tx(self.jl_pkt(sock, JL_HELLO), 'hello')
        r = self.drain_until(JL_HELLO_ACK, 'hello')
        if r is None:
            self.log("    -> HELLO failed (no HELLO_ACK)")
            return False
        self.log("    -> HELLO ACK")

        self.tx(struct.pack('<HHBBH', sock, 8, 0x70, 0, 1), 'unk1-cmd')
        self.rx('unk1-seq', timeout=3000)
        self.tx(struct.pack('<HH', sock, 5) + bytes([0x00]), 'unk1-data')
        self.drain_until(0x64, 'unk1')
        self.log("    -> StartStream complete")
        return True

    def jl_send_recv(self, sock, cmd, label='jl'):
        """Send a JL command and read the full response chain."""
        self.tx(self.jl_pkt(sock, cmd), label)
        self.rx('%s-seq' % label, timeout=3000)
        r = self.rx('%s-data' % label, timeout=5000)
        return r

    def jl_device_info(self, sock):
        return self.jl_send_recv(sock, JL_DEVICE_INFO, 'devinfo')

    def jl_boot_metrics(self, sock):
        return self.jl_send_recv(sock, JL_BOOT_METRICS, 'bootmetrics')

    def jl_os_metrics(self, sock):
        return self.jl_send_recv(sock, JL_OS_METRICS, 'osmetrics')

    # ---- JVM Debug ----

    def jvm_pkt(self, sock, cmd, params=b''):
        """Build a JVM Debug packet: [sock u16 LE][size u16 LE][inner_size u16 BE][cmd u8][params]"""
        inner_size = 1 + len(params)
        total = 4 + 2 + 1 + len(params)
        return struct.pack('<HH', sock, total) + struct.pack('>H', inner_size) + bytes([cmd]) + params

    def jvm_init(self, sock):
        """Initialize JVM Debug session (send 0x53, drain responses)."""
        self.tx(self.jvm_pkt(sock, 0x53), 'jvm-init')
        for _ in range(4):
            r = self.rx('jvm-init', timeout=3000)
            if r is None:
                break
        return True

    def jvm_get_modules(self, sock, max_pages=200):
        """Get all JVM modules. Returns list of (id, uid, name)."""
        modules = []
        offset = 0
        for _ in range(max_pages):
            self.tx(self.jvm_pkt(sock, 0x8D, struct.pack('>I', offset)), 'mods')
            # First response on our socket = size (2-byte BE expected count)
            r_info = self.rx_sock(sock, 'mods-info', timeout=5000)
            if not r_info or len(r_info) < 6:
                break
            expect = struct.unpack('>H', r_info[4:6])[0]
            if expect == 0:
                break
            # Second response on our socket = module data
            r_data = self.rx_sock(sock, 'mods-data', timeout=5000)
            if not r_data or len(r_data) <= 8:
                break
            d = r_data[4:]
            count = struct.unpack('>I', d[0:4])[0]
            off = 4
            page_mods = []
            for _ in range(count):
                if off + 10 > len(d):
                    break
                mod_id = struct.unpack('>I', d[off:off+4])[0]
                uid = struct.unpack('>I', d[off+4:off+8])[0]
                name_len = struct.unpack('>H', d[off+8:off+10])[0]
                if off + 10 + name_len > len(d):
                    break
                name = d[off+10:off+10+name_len].decode('ascii', errors='replace')
                page_mods.append((mod_id, uid, name))
                off += 10 + name_len
            modules.extend(page_mods)
            if len(page_mods) < count or count == 0:
                break
            offset += count
        return modules

    def jvm_read_object(self, sock, addr):
        """Read JVM object data at address (cmd 0x50). Returns raw response or None."""
        self.tx(self.jvm_pkt(sock, 0x50, struct.pack('>I', addr)), 'objread')
        r_info = self.rx_sock(sock, 'objread-info', timeout=5000)
        if not r_info or len(r_info) < 6:
            return None
        r_data = self.rx_sock(sock, 'objread-data', timeout=5000)
        return r_data

    def jvm_xact(self, sock, cmd, params=b''):
        """Send a JVM command and return all response packets on our socket."""
        self.tx(self.jvm_pkt(sock, cmd, params), 'jvm:0x%02X' % cmd)
        results = []
        for _ in range(20):
            r = self.rx_sock(sock, 'jvm:0x%02X' % cmd, timeout=5000)
            if r is None:
                break
            results.append(r)
        return results

    def jvm_get_threads(self, sock):
        """Get thread list. Returns list of thread IDs."""
        self.tx(self.jvm_pkt(sock, 0x08), 'threads')
        r_info = self.rx_sock(sock, 'threads-info', timeout=5000)
        if not r_info or len(r_info) < 6:
            return []
        expect = struct.unpack('>H', r_info[4:6])[0]
        if expect == 0:
            return []
        r_data = self.rx_sock(sock, 'threads-data', timeout=5000)
        if not r_data:
            return []
        d = r_data[4:]
        nbr = struct.unpack('>I', d[0:4])[0]
        threads = []
        off = 4
        for _ in range(nbr):
            if off + 4 > len(d):
                break
            threads.append(struct.unpack('>I', d[off:off+4])[0])
            off += 4
        return threads

    def send_loader_opcode(self, sock, opcode, payload=b''):
        body = bytes([opcode]) + payload
        self.tx(self.ch_pkt(sock, body), 'ldr:0x%02X' % opcode)
        r = self.rx('ldr:0x%02X' % opcode, timeout=3000)
        return r

    # ---- Desktop channel (RIM Desktop) ----

    DB_DATA = 0x40
    DB_DONE = 0x41
    DB_FRAG = 0x60
    CLOSE_SOCKET = 0x0B

    def desktop_init(self, sock):
        """Initialize Desktop channel: LoadCommandTable + GetDBDB bootstrap."""
        time.sleep(0.3)
        while self.rx('drain', timeout=500): pass
        self._desktop_sock = sock
        self._desktop_table_cmd = None
        if not self._desktop_sync_send(sock, bytes([self.DB_DATA, 0x00, 0x00, 0x01, 0x00, 0x00])):
            return False
        self._desktop_db_packet(sock)
        self._desktop_next_record(sock)
        self._desktop_next_record(sock)
        cmd_table_raw = []
        for pkt in [self._desktop_db_packet(sock)]:
            if pkt[0] == self.DB_DATA and pkt[1]:
                cmd_table_raw.append(pkt[1])
        for r in cmd_table_raw:
            if len(r) > 6:
                d = r[6:]
                off = 0
                while off + 3 <= len(d):
                    sz = d[off] | (d[off+1] << 8)
                    code = d[off+2]
                    name_end = off + 3 + sz - 1
                    if name_end <= len(d):
                        name = d[off+3:name_end].split(b'\x00')[0].decode('ascii', errors='replace')
                        if 'Database' in name or 'db' in name.lower():
                            self._desktop_table_cmd = code
                            break
                    off += 2 + sz
        if self._desktop_table_cmd is None:
            self._desktop_table_cmd = 0x01
        if not self._desktop_sync_send(sock, bytes([self.DB_DATA, self._desktop_table_cmd, 0x4C])):
            return False
        self._desktop_db_packet(sock)
        self._desktop_next_record(sock)
        self.log("  Desktop init complete (tableCmd=0x%02X)" % self._desktop_table_cmd)
        return True

    def _desktop_sync_send(self, sock, data):
        pkt = struct.pack('<HH', sock, 4 + len(data)) + data
        self.tx(pkt, 'db')
        for _ in range(5):
            r = self.rx('db', timeout=5000)
            if r and len(r) >= 5 and r[4] == CMD_SEQUENCE_HANDSHAKE:
                return True
            if r and len(r) >= 5 and r[4] == self.CLOSE_SOCKET:
                return False
        return False

    def _desktop_db_packet(self, sock):
        frags = []
        while True:
            for _ in range(10):
                r = self.rx('db', timeout=5000)
                if r is None: return (None, None)
                if len(r) < 5: continue
                ps = r[0] | (r[1] << 8)
                cmd = r[4]
                if ps == 0:
                    if cmd == self.CLOSE_SOCKET: return ('CLOSED', r)
                    continue
                if ps == sock:
                    if cmd == self.DB_DATA:
                        if frags:
                            frags.append(r)
                            combined = b''
                            for f in frags: combined += f[6:]
                            return (self.DB_DATA, frags[0][:6] + combined)
                        return (self.DB_DATA, r)
                    elif cmd == self.DB_FRAG:
                        frags.append(r)
                        break
                    elif cmd == self.DB_DONE:
                        return (self.DB_DONE, r)
                    else:
                        return (cmd, r)
                break
            else:
                continue
            break
        return (None, None)

    def _desktop_next_record(self, sock):
        if not self._desktop_sync_send(sock, bytes([self.DB_DONE, 0x00, 0x00])):
            return (None, None)
        return self._desktop_db_packet(sock)

    def desktop_get_state_table(self, db_id):
        sock = self._desktop_sock
        tc = self._desktop_table_cmd
        data = bytes([self.DB_DATA, tc, 0x53]) + struct.pack('<H', db_id)
        if not self._desktop_sync_send(sock, data): return []
        all_state = b''
        cmd, r = self._desktop_db_packet(sock)
        while cmd is not None and cmd != self.DB_DONE and cmd != 'CLOSED':
            if r and cmd in (self.DB_DATA, self.DB_FRAG): all_state += r[6:]
            cmd, r = self._desktop_next_record(sock)
        if not all_state or all_state[0] != 0x53: return []
        entries = []
        offset = 6
        while offset + 12 <= len(all_state):
            rectype = all_state[offset]
            index = all_state[offset+1] | (all_state[offset+2] << 8)
            uid = struct.unpack_from('<I', all_state, offset+3)[0]
            flags = all_state[offset+7]
            entries.append((index, uid, rectype, flags))
            offset += 12
        return entries

    def desktop_get_record(self, db_id, index):
        sock = self._desktop_sock
        tc = self._desktop_table_cmd
        data = bytes([self.DB_DATA, tc, 0x46]) + struct.pack('<HH', db_id, index)
        if not self._desktop_sync_send(sock, data): return None
        cmd, r = self._desktop_db_packet(sock)
        result = r[6:] if r and len(r) > 6 and cmd == self.DB_DATA else None
        self._desktop_next_record(sock)
        return result

    def desktop_get_count(self, db_id):
        sock = self._desktop_sock
        tc = self._desktop_table_cmd
        data = bytes([self.DB_DATA, tc, 0x4E]) + struct.pack('<H', db_id)
        if not self._desktop_sync_send(sock, data): return -1
        cmd, r = self._desktop_db_packet(sock)
        if cmd == self.DB_DATA and r and len(r) > 10:
            return r[8] | (r[9] << 8)
        self._desktop_next_record(sock)
        return -1


# ================================================================ CLI verbs

def cmd_probe(bb, args):
    """Detect which USB mode is active."""
    print("Scanning for BlackBerry USB devices...")
    devs = list(usb.core.find(find_all=True, idVendor=VID))
    if not devs:
        print("No BlackBerry devices found.")
        print("  For BootROM: remove battery, plug USB, insert battery")
        print("  For OS session: device must be running normally with USB cable")
        return 1
    for d in devs:
        pid = d.idProduct
        label = {0x0001: 'BootROM', 0x8004: 'OS session'}.get(pid, 'unknown')
        print("  Found: VID=%04X PID=%04X (%s)" % (VID, pid, label))
        try:
            print("    Manufacturer: %s" % d.manufacturer)
            print("    Product: %s" % d.product)
        except Exception:
            pass
    return 0


def cmd_bootrom(bb, args):
    """Full BootROM probe: SetMode, password, GetVar."""
    print("Waiting for BootROM (PID 0001)...")
    print("  Remove battery, plug USB, insert battery")
    if not bb.open(target_pid=PID_BOOTROM, timeout=180):
        print("FAILED: BootROM never appeared")
        return 1
    print("BootROM claimed OK")

    try:
        # The 9930 research (session07) found: SetMode first, no ping.
        # Ping wedges the device. Try SetMode(1) = RIM-BootLoader.
        # On the 9930, this accepts then streams 0x09 and kills OUT.
        # The 9900 may behave differently.

        print("\n== SetMode(1) RIM-BootLoader ==")
        rcmd, rmode, payload = bb.bootrom_set_mode(1)
        if rcmd == CMD_SET_MODE_OK:
            print("  SUCCESS: SetMode accepted (mode=%d)" % rmode)
            print("  Payload: %s" % payload.hex())
        elif rcmd == CMD_SET_MODE_FAIL:
            print("  FAILED: SetMode rejected (0x09)")
        else:
            print("  Unexpected: cmd=0x%02X" % (rcmd or 0))

        # Try password exchange immediately (session07: this is the missing step)
        print("\n== GetPasswordInfo ==")
        rcmd2, rmode2, payload2 = bb.bootrom_get_pass_info()
        if rcmd2 == CMD_PASS_INFO_REPLY:
            print("  Password info received: %s" % payload2.hex())
            print("  Trying empty password...")
            rcmd3, rmode3, payload3 = bb.bootrom_send_password(b'')
            if rcmd3 == CMD_PASS_CORRECT:
                print("  PASSWORD ACCEPTED")
            else:
                print("  Password result: cmd=0x%02X" % (rcmd3 or 0))
        elif rcmd2 == CMD_PASS_CORRECT:
            print("  No password required (direct accept)")
        elif rcmd2 is None:
            print("  Timeout — device stopped servicing OUT (wedge)")
            print("  This matches 9930 behavior: 1 command then dead")
        else:
            print("  Unexpected: cmd=0x%02X" % rcmd2)

        # If we got past password, try GetVar
        if rcmd2 is not None:
            print("\n== GetVar (model info) ==")
            rcmd4, rmode4, payload4 = bb.bootrom_get_var(2, 2000)
            if rcmd4 == CMD_GET_VAR_REPLY:
                print("  Model info (%d bytes): %s" % (len(payload4), payload4[:80].hex()))
                if len(payload4) >= 20:
                    model_id = u32(payload4[16:20])
                    print("  Model ID: 0x%08X" % model_id)
            elif rcmd4 is None:
                print("  Timeout — device wedged after password")
            else:
                print("  Unexpected: cmd=0x%02X" % (rcmd4 or 0))

        # Check for 0x09 stream (the 9930 wedge pattern)
        print("\n== Checking for 0x09 stream ==")
        for i in range(3):
            r = bb.rx('stream-check', timeout=500)
            if r and len(r) >= 5 and r[4] == CMD_SET_MODE_FAIL:
                print("  0x09 stream detected (packet %d)" % (i + 1))
            elif r is None:
                print("  No more data (good — not streaming)")
                break

    finally:
        bb.close()
    return 0


def cmd_bootrom_setmode_first(bb, args):
    """Try SetMode without ping first (the bb-usbdl approach)."""
    print("Waiting for BootROM (PID 0001)...")
    if not bb.open(target_pid=PID_BOOTROM, timeout=180):
        print("FAILED: BootROM never appeared")
        return 1

    try:
        print("== Trying SetMode(1) first (no ping) ==")
        rcmd, rmode, payload = bb.bootrom_set_mode(1)
        print("  Result: cmd=0x%02X mode=0x%02X" % (rcmd or 0, rmode or 0))
        if payload:
            print("  Payload: %s" % payload.hex())

        if rcmd == CMD_SET_MODE_OK:
            print("\n== SetMode accepted — trying GetPasswordInfo ==")
            rcmd2, _, pl2 = bb.bootrom_get_pass_info()
            if rcmd2 is not None:
                print("  Password info: cmd=0x%02X data=%s" % (rcmd2, pl2.hex()))
            else:
                print("  Timeout (OUT wedged)")
    finally:
        bb.close()
    return 0


def os_session_init(bb):
    """Open OS session and run Barry-style initialization."""
    print("Opening OS session (PID 8004)...")
    if not bb.open(target_pid=PID_OS, timeout=10):
        print("FAILED: device not present")
        return False
    print("== Barry-style init ==")
    if not bb.os_init():
        print("WARNING: init failed, SELECT_MODE may not work")
    return True


def cmd_channels(bb, args):
    """Enumerate all channels on OS session."""
    if not os_session_init(bb):
        return 1

    try:
        print("\n== Channel enumeration ==")
        for name in CHANNEL_NAMES:
            # Each SELECT_MODE needs a fresh device state (USB reset + re-init)
            bb.usb_reset()
            time.sleep(0.3)
            bb.close()
            if not bb.open(target_pid=PID_OS, timeout=5):
                print("  Lost device during scan")
                break
            bb.os_init()
            sock = bb.select_mode(name)
            if sock is not None:
                print("    Channel '%s' -> socket %d" % (name, sock))
                ok = bb.open_socket(sock)
                print("    Socket open: %s" % ok)
    finally:
        bb.close()
    return 0


def cmd_bypass(bb, args):
    """Open RIM Bypass channel and try loader opcodes."""
    if not os_session_init(bb):
        return 1

    try:
        print("== Select RIM Bypass ==")
        sock = bb.select_mode('RIM Bypass')
        if sock is None:
            print("RIM Bypass not available")
            return 1
        print("RIM Bypass socket: %d" % sock)

        if not bb.open_socket(sock):
            print("Could not open socket")
            return 1

        # Try HELLO handshake with proper JL packet framing (session27: 0x64→0x65)
        print("\n== HELLO handshake (0x64) ==")
        bb.tx(bb.jl_pkt(sock, JL_HELLO), 'hello')
        r = bb.rx('hello', timeout=3000)
        if r:
            print("  HELLO response: %s" % r.hex())

        # Try loader opcodes
        print("\n== Loader opcode: NvStoreDump (0x92) ==")
        r = bb.send_loader_opcode(sock, LDR_NV_STORE_DUMP)
        if r:
            print("  NVS response (%d bytes): %s" % (len(r), r[:128].hex()))

        print("\n== Loader opcode: DeviceInfo (0x71) ==")
        r = bb.send_loader_opcode(sock, JL_DEVICE_INFO)
        if r:
            print("  DeviceInfo response: %s" % r[:128].hex())

    finally:
        bb.close()
    return 0


def cmd_bypass_nvs(bb, args):
    """Comprehensive NVS read via Bypass channel — tries multiple handshake strategies.

    Strategy 1: Raw ChannelPacket 0x92 (no handshake)
    Strategy 2: JL HELLO (0x64→0x65) + SetUnknown1 + 0x92
    Strategy 3: BbDevMgr INFO_REQUEST (opcode 1) + CHANNEL_OPEN_REQUEST (opcode 3) + 0x92
    Strategy 4: BootImage handshake (0x03/0x07 tunnel types) + 0x92
    """
    strategies = [
        ("raw",        "Raw NvStoreDump (no handshake)"),
        ("jl-hello",   "JL StartStream (HELLO+SetUnknown1) then NvStoreDump"),
        ("bbdevmgr",   "BbDevMgr channel open (INFO+OPEN) then NvStoreDump"),
        ("bootimage",  "BootImage handshake (tunnel 0x03/0x07) then NvStoreDump"),
    ]

    for strat_key, strat_desc in strategies:
        print("\n" + "=" * 60)
        print("Strategy: %s" % strat_desc)
        print("=" * 60)

        # Fresh session for each strategy
        if bb.dev:
            bb.dev.reset()
            time.sleep(2)
            bb.close()
        if not bb.open(target_pid=PID_OS, timeout=10):
            print("FAILED: device not present")
            return 1
        bb.os_init()

        sock = bb.select_mode('RIM Bypass')
        if sock is None:
            print("RIM Bypass not available")
            continue
        if not bb.open_socket(sock):
            print("Could not open socket")
            continue

        if strat_key == "raw":
            # Send 0x92 immediately — 9930 got transport ACK only
            print("  Sending NvStoreDump (0x92)...")
            r = bb.send_loader_opcode(sock, LDR_NV_STORE_DUMP)
            _check_nvs_response(r, sock, bb)

        elif strat_key == "jl-hello":
            # Full JL StartStream on the Bypass socket
            print("  Sending HELLO (0x64)...")
            bb.tx(bb.jl_pkt(sock, JL_HELLO), 'hello')
            hello_ack = False
            for _ in range(5):
                r = bb.rx('hello', timeout=3000)
                if r is None:
                    break
                if len(r) >= 5 and r[4] == JL_HELLO_ACK:
                    hello_ack = True
                    break
                # 0x13 = sequence, 0x01 = ready — keep draining
            if hello_ack:
                print("  HELLO_ACK received! Sending SetUnknown1...")
                bb.tx(struct.pack('<HHBBH', sock, 8, 0x70, 0, 1), 'unk1-cmd')
                bb.rx('unk1-seq', timeout=3000)
                bb.tx(struct.pack('<HH', sock, 5) + bytes([0x00]), 'unk1-data')
                bb.drain_until(0x64, 'unk1')
                print("  StartStream complete. Sending NvStoreDump...")
            else:
                print("  No HELLO_ACK — trying NvStoreDump anyway...")
            r = bb.send_loader_opcode(sock, LDR_NV_STORE_DUMP)
            _check_nvs_response(r, sock, bb)

        elif strat_key == "bbdevmgr":
            # Try BbDevMgr-style channel open (opcodes from session24b)
            # INFO_REQUEST = opcode 1, CHANNEL_OPEN_REQUEST = opcode 3
            print("  Sending BbDevMgr INFO_REQUEST (opcode 1)...")
            bb.tx(bb.ch_pkt(sock, bytes([0x01])), 'info-req')
            r = bb.rx('info-reply', timeout=3000)
            if r:
                print("  INFO reply: %s" % r.hex())

            print("  Sending CHANNEL_OPEN_REQUEST (opcode 3)...")
            # Channel name as payload (NUL-padded)
            ch_name = b'RIMDeviceConfig\x00'
            bb.tx(bb.ch_pkt(sock, bytes([0x03]) + ch_name), 'ch-open')
            r = bb.rx('ch-open-reply', timeout=3000)
            if r:
                print("  OPEN reply: %s" % r.hex())
                # Try a second time with just the opcode
                r2 = bb.rx('ch-open-extra', timeout=1000)
                if r2:
                    print("  Extra: %s" % r2.hex())

            print("  Sending NvStoreDump (0x92)...")
            r = bb.send_loader_opcode(sock, LDR_NV_STORE_DUMP)
            _check_nvs_response(r, sock, bb)

        elif strat_key == "bootimage":
            # BootImage handshake: session30 says tunnel types 0x03 and 0x07
            # The tunnel parser expects: [u8 type][u16 len][payload]
            print("  Sending BootImage handshake type 0x03...")
            # Type 0x03 with minimal payload
            hi_pkt = bytes([0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00])
            bb.tx(bb.ch_pkt(sock, hi_pkt), 'bi-hello')
            r = bb.rx('bi-reply', timeout=3000)
            if r:
                print("  BootImage reply: %s" % r.hex())

            # Type 0x07 (second tunnel type seen)
            print("  Sending BootImage type 0x07...")
            hi_pkt2 = bytes([0x07, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00])
            bb.tx(bb.ch_pkt(sock, hi_pkt2), 'bi-type7')
            r = bb.rx('bi-reply2', timeout=3000)
            if r:
                print("  BootImage reply: %s" % r.hex())

            print("  Sending NvStoreDump (0x92)...")
            r = bb.send_loader_opcode(sock, LDR_NV_STORE_DUMP)
            _check_nvs_response(r, sock, bb)

    bb.close()
    return 0


def _check_nvs_response(r, sock, bb):
    """Check NvStoreDump response for actual data vs transport-only ACK."""
    if r is None:
        print("  -> Timeout (no response)")
        return
    if len(r) <= 12:
        # Likely just transport ACK
        if len(r) >= 5 and r[4] == CMD_SEQUENCE_HANDSHAKE:
            print("  -> Transport ACK only (0x13) — handshake needed")
            # Try reading more
            r2 = bb.rx('nvs-data', timeout=3000)
            if r2 and len(r2) > 8:
                print("  -> NVS DATA after ACK (%d bytes)!" % len(r2))
                hexdump(r2[:min(256, len(r2))])
                return
            elif r2:
                print("  -> Follow-up: %s" % r2.hex())
        else:
            print("  -> Short response: %s" % r.hex())
    else:
        print("  -> NVS DATA (%d bytes)!" % len(r))
        hexdump(r[:min(256, len(r))])
        # Look for property 0x32
        for i in range(len(r) - 1):
            if r[i] == 0x32 and r[i + 1] in (0x00, 0x01):
                print("  ** POSSIBLE NVS prop 0x32 at offset %d, value=%d **" % (i, r[i + 1]))


def cmd_jl_loader(bb, args):
    """Open JavaLoader, do HELLO, try loader opcodes."""
    if not os_session_init(bb):
        return 1

    try:
        print("== Select RIM_JavaLoader ==")
        sock = bb.select_mode('RIM_JavaLoader')
        if sock is None:
            print("JavaLoader not available")
            return 1

        if not bb.open_socket(sock):
            print("Could not open socket")
            return 1

        print("\n== JavaLoader HELLO ==")
        ok = bb.jl_hello(sock)
        if not ok:
            print("HELLO failed — trying without it")

        # After HELLO, try loader opcodes via ChannelPacket
        print("\n== NvStoreDump (0x92) via JavaLoader channel ==")
        r = bb.send_loader_opcode(sock, LDR_NV_STORE_DUMP)
        if r:
            print("  Response: %s" % r[:128].hex())

        print("\n== DeletePersistentStore (0x11) — READ ONLY, checking response ==")
        # session27: 0x11 returns 0x6F (rejected) on the 9930
        r = bb.send_loader_opcode(sock, LDR_DELETE_PERSIST)
        if r:
            print("  Response: %s" % r.hex())
            if len(r) >= 5 and r[4] == 0x6F:
                print("  -> Rejected (0x6F), same as 9930")

        print("\n== loaderDebugMode (0x70) ==")
        r = bb.send_loader_opcode(sock, JL_SET_DEBUG)
        if r:
            print("  Response: %s" % r.hex())

    finally:
        bb.close()
    return 0


def cmd_nvdump(bb, args):
    """Try NvStoreDump on every available channel."""
    channels_to_try = ['RIM Bypass', 'RIM_JavaLoader', 'RIM Desktop']

    try:
        for name in channels_to_try:
            if bb.dev:
                bb.usb_reset()
                time.sleep(0.3)
                bb.close()
            if not bb.open(target_pid=PID_OS, timeout=5):
                print("  Lost device")
                break
            bb.os_init()

            print("\n== NvStoreDump on '%s' ==" % name)
            sock = bb.select_mode(name)
            if sock is None:
                continue
            if not bb.open_socket(sock):
                continue

            # Try with JL HELLO first
            bb.tx(bb.jl_pkt(sock, JL_HELLO), 'hello')
            bb.rx('hello-reply', timeout=2000)

            # Try NvStoreDump
            r = bb.send_loader_opcode(sock, LDR_NV_STORE_DUMP)
            if r and len(r) > 8:
                print("  NVS DATA (%d bytes):" % len(r))
                # Look for property 0x32 (JVM secure flag)
                hexdump(r[:min(256, len(r))])
            elif r:
                print("  Response (no data): %s" % r.hex())
            else:
                print("  Timeout")
    finally:
        bb.close()
    return 0


def cmd_info(bb, args):
    """Read device info via JavaLoader (corrected handshake)."""
    if not os_session_init(bb):
        return 1

    try:
        sock = bb.select_mode('RIM_JavaLoader')
        if sock is None:
            print("JavaLoader not available")
            return 1
        if not bb.open_socket(sock):
            return 1

        if not bb.jl_start_stream(sock):
            print("StartStream failed")
            return 1

        print("\n== Device Info (0x71) ==")
        r = bb.jl_device_info(sock)
        if r and len(r) > 8:
            parse_device_info(r)

        print("\n== OS Metrics (0x78) ==")
        r = bb.jl_os_metrics(sock)
        if r and len(r) > 8:
            d = r[8:]
            build = d[0x20:0x2C].split(b'\x00')[0].decode('ascii', errors='replace')
            build_time = d[0x2C:0x38].split(b'\x00')[0].decode('ascii', errors='replace')
            token = d[0x08:0x18].split(b'\x00')[0].decode('ascii', errors='replace')
            desc = d[0x38:0x58].split(b'\x00')[0].decode('ascii', errors='replace')
            print("  Build: %s %s" % (build, build_time))
            print("  Token: %s" % token)
            print("  Description: %s" % desc)

        print("\n== Boot Metrics (0x79) ==")
        r = bb.jl_boot_metrics(sock)
        if r and len(r) > 8:
            d = r[8:]
            loader_ver = d[0x140:0x150].split(b'\x00')[0].decode('ascii', errors='replace') if len(d) > 0x150 else '?'
            boot_build = d[0x60:0x6C].split(b'\x00')[0].decode('ascii', errors='replace') if len(d) > 0x6C else '?'
            boot_time = d[0x6C:0x78].split(b'\x00')[0].decode('ascii', errors='replace') if len(d) > 0x78 else '?'
            print("  Loader: %s" % loader_ver)
            print("  Boot build: %s %s" % (boot_build, boot_time))
            if len(d) > 0xC0:
                props_start = 0xB0
                off = props_start
                props = []
                while off + 1 < min(len(d), props_start + 40):
                    pid = d[off]
                    val = d[off+1]
                    if pid == 0xFF:
                        break
                    props.append((pid, val))
                    off += 2
                if props:
                    print("  Boot properties: %s" % ', '.join('0x%02X=%d' % (p, v) for p, v in props))

    finally:
        bb.close()
    return 0


def cmd_jvm_modules(bb, args):
    """List all JVM modules via JVM Debug channel."""
    if not os_session_init(bb):
        return 1

    try:
        sock = bb.select_mode('RIM_JVMDebug')
        if sock is None:
            print("JVMDebug not available")
            return 1
        if not bb.open_socket(sock):
            return 1
        bb.jvm_init(sock)

        print("Reading JVM module list...")
        modules = bb.jvm_get_modules(sock)
        print("Total: %d modules" % len(modules))
        for mid, uid, name in modules:
            print("  %4d  uid=0x%08X  %s" % (mid, uid, name))

        print("\nReading thread list...")
        threads = bb.jvm_get_threads(sock)
        print("Total: %d threads" % len(threads))
        for i, tid in enumerate(threads):
            print("  %3d: 0x%08X" % (i, tid))

    finally:
        bb.close()
    return 0


def cmd_quick_test(bb, args):
    """Quick connectivity test: probe + try one SelectMode."""
    if not bb.open(target_pid=PID_OS, timeout=5):
        print("FAILED: device not found (PID 8004)")
        print("  Is the phone plugged in and turned on?")
        return 1

    try:
        print("== Init ==")
        ok = bb.os_init()
        if not ok:
            print("Init failed")
            return 1

        print("\n== SelectMode: RIM_JavaLoader ==")
        sock = bb.select_mode('RIM_JavaLoader')
        if sock is not None:
            print("SUCCESS: JavaLoader available on socket %d" % sock)
            print("The device is ready for root tool operations.")
            return 0
        else:
            print("FAILED: SelectMode returned NOT_SELECTED")
            print()
            print("The phone is probably LOCKED. To fix:")
            print("  1. Unlock the phone (enter password if set)")
            print("  2. Unplug and replug the USB cable")
            print("  3. Wait 5 seconds")
            print("  4. Run this test again")
            return 1
    finally:
        bb.close()


def cmd_brute_bootrom(bb, args):
    """Loop: catch BootROM, try one command, report. User battery-cycles."""
    commands = [
        ("SetMode(1) RIM-BootLoader", lambda b: b.bootrom_set_mode(1)),
        ("GetVar(2)", lambda b: b.bootrom_get_var(2, 2000)),
        ("GetPasswordInfo", lambda b: b.bootrom_get_pass_info()),
        ("Ping", lambda b: b.bootrom_ping()),
        ("SetMode(0) RIM REINIT", lambda b: b.bootrom_set_mode(0)),
        ("SetMode(3) RIM UPL", lambda b: b.bootrom_set_mode(3)),
    ]

    idx = int(args.start) if hasattr(args, 'start') and args.start else 0
    print("Brute-force BootROM probe: trying one command per battery cycle")
    print("Commands queued: %s" % ', '.join(c[0] for c in commands[idx:]))

    while idx < len(commands):
        name, fn = commands[idx]
        print("\n--- Round %d: %s ---" % (idx, name))
        print("Remove battery, plug USB, insert battery...")

        if not bb.open(target_pid=PID_BOOTROM, timeout=300):
            print("Timeout — BootROM never appeared. Try again.")
            continue

        try:
            rcmd, rmode, payload = fn(bb)
            print("  Result: cmd=0x%02X mode=0x%02X" % (rcmd or 0, rmode or 0))
            if payload:
                print("  Payload (%d): %s" % (len(payload), payload[:128].hex()))

            # Check for wedge
            r = bb.rx('post-check', timeout=800)
            if r and len(r) >= 5 and r[4] == CMD_SET_MODE_FAIL:
                print("  Post-command: 0x09 stream (wedge)")
            elif r is None:
                print("  Post-command: clean (no wedge!)")

        except Exception as e:
            print("  Error: %s" % e)
        finally:
            bb.close()

        idx += 1
        if idx < len(commands):
            print("\nNext: %s" % commands[idx][0])
            print("Battery-cycle the device and press Enter...")
            try:
                input()
            except (EOFError, KeyboardInterrupt):
                break

    print("\nBrute probe complete.")
    return 0


# ---- Helpers ----

def hexdump(data, width=16):
    for i in range(0, len(data), width):
        chunk = data[i:i + width]
        hx = ' '.join('%02x' % b for b in chunk)
        asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
        print("  %04x  %-*s  %s" % (i, width * 3, hx, asc))


def parse_device_info(raw):
    if len(raw) < 20:
        print("  Too short: %s" % raw.hex())
        return
    # JavaLoader device info response is after the 8-byte header
    data = raw[8:] if len(raw) > 8 else raw
    print("  Raw (%d bytes): %s" % (len(data), data[:80].hex()))
    if len(data) >= 16:
        print("  Possible fields:")
        for off in range(0, min(32, len(data) - 3), 4):
            val = u32(data[off:off + 4])
            print("    +%02X: 0x%08X (%d)" % (off, val, val))


# ── .cod signing ──────────────────────────────────────────────

def cod_parse_sigs(data):
    """Parse .cod → (code_bytes, [(key_id, sig_data), ...]).
    Scans from end, peeling off 128/256-byte sig blocks until 8-byte zero pad."""
    sigs = []
    end = len(data)
    while end > 12:
        found = False
        for sig_data_size in [128, 256, 64]:
            sig_len = 4 + sig_data_size
            block_size = 4 + sig_len
            bs = end - block_size
            if bs < 8:
                continue
            cnt = struct.unpack('<H', data[bs:bs+2])[0]
            sl = struct.unpack('<H', data[bs+2:bs+4])[0]
            if cnt == 1 and sl == sig_len:
                ki = struct.unpack('<I', data[bs+4:bs+8])[0]
                if 0 < ki <= 0xFFFFFFFF:
                    sigs.insert(0, (ki, data[bs+8:end]))
                    end = bs
                    found = True
                    break
        if not found:
            break
    return (data[:end], sigs) if sigs else (data, [])


def cod_build_sigs(sigs):
    """Build signature section from [(key_id, sig_data), ...]."""
    out = b''
    for ki, sd in sigs:
        out += struct.pack('<HH', 1, 4 + len(sd))
        out += struct.pack('<I', ki) + sd
    return out


COD_KEY_NAMES = {
    0x33: '0x33 (RIM internal)',
    0x414252: 'ABR (app bundle)',
    0x424252: 'BBR (BB runtime)',
    0x434352: 'CCR',
    0x494352: 'ICR',
    0x494449: 'IDI',
    0x524352: 'RCR',
    0x545252: 'TRR (third-party)',
    0x42444952: 'RIDB',
    0x44494242: 'BBID',
    0x54545252: 'TTRR (third-party ext)',
}


def cmd_jvm_read(bb, args):
    """Read JVM object/memory at an address via JVM Debug."""
    if not os_session_init(bb):
        return 1
    try:
        sock = bb.select_mode('RIM_JVMDebug')
        if sock is None:
            print("JVMDebug not available")
            return 1
        if not bb.open_socket(sock):
            return 1
        bb.jvm_init(sock)

        addr = int(args.address, 0)
        print("Reading JVM object at 0x%08X..." % addr)
        r = bb.jvm_read_object(sock, addr)
        if r:
            print("Response (%d bytes): %s" % (len(r), r.hex()))
            if len(r) > 8:
                d = r[4:]
                print("Data (%d bytes):" % len(d))
                for off in range(0, len(d), 16):
                    chunk = d[off:off+16]
                    ascii_rep = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
                    print("  %04X: %-48s %s" % (off, chunk.hex(), ascii_rep))
        else:
            print("No response (timeout or error)")
    finally:
        bb.close()
    return 0


def cmd_jvm_probe(bb, args):
    """Probe all unknown JVM Debug commands."""
    if not os_session_init(bb):
        return 1
    try:
        sock = bb.select_mode('RIM_JVMDebug')
        if sock is None:
            print("JVMDebug not available")
            return 1
        if not bb.open_socket(sock):
            return 1
        bb.jvm_init(sock)

        cmds = [
            (0x01, 'Unknown02', b''),
            (0x06, 'Status', b''),
            (0x0D, 'Unknown13', struct.pack('>I', 0)),
            (0x0E, 'Unknown11', b''),
            (0x44, 'Unknown06', struct.pack('>I', 0)),
            (0x45, 'Unknown07', struct.pack('>I', 0)),
            (0x46, 'Unknown10', struct.pack('>I', 0)),
            (0x50, 'Unknown12/ObjRead', struct.pack('>I', 0)),
            (0x54, 'Unknown08', struct.pack('>I', 0)),
            (0x84, 'Unknown15', struct.pack('>I', 0)),
            (0x85, 'Unknown14', struct.pack('>I', 0)),
            (0x8A, 'Unknown04', b''),
            (0x90, 'Unknown05', b''),
        ]

        for cmd, name, params in cmds:
            print("\n--- 0x%02X %s ---" % (cmd, name))
            pkts = bb.jvm_xact(sock, cmd, params)
            for i, p in enumerate(pkts):
                d = p[4:]
                ascii_rep = ''.join(chr(b) if 32 <= b < 127 else '.' for b in d[:32])
                print("  pkt %d (%d bytes): %s  %s" % (i, len(p), d[:32].hex(), ascii_rep))

    finally:
        bb.close()
    return 0


def cmd_desktop(bb, args):
    """Read Desktop databases. Use --db N to read a specific DB, or --all for summary."""
    if not os_session_init(bb):
        return 1
    try:
        sock = bb.select_mode('RIM Desktop')
        if sock is None:
            print("RIM Desktop not available")
            return 1
        if not bb.open_socket(sock):
            return 1
        if not bb.desktop_init(sock):
            print("Desktop init failed")
            return 1

        if hasattr(args, 'db') and args.db is not None:
            db_id = int(args.db)
            entries = bb.desktop_get_state_table(db_id)
            print("DB #%d: %d records" % (db_id, len(entries)))
            for idx, uid, rectype, flags in entries:
                rec = bb.desktop_get_record(db_id, idx)
                rec_hex = rec.hex() if rec else '(empty)'
                if len(rec_hex) > 160:
                    rec_hex = rec_hex[:160] + '...'
                print("  [%d] uid=0x%08X type=%d flags=0x%02X: %s" % (idx, uid, rectype, flags, rec_hex))
        else:
            print("Scanning all databases...")
            for db_id in range(200):
                entries = bb.desktop_get_state_table(db_id)
                if entries:
                    print("  DB #%3d: %d records" % (db_id, len(entries)))

    finally:
        bb.close()
    return 0


def cmd_cod_info(bb, args):
    """Show signing info for a .cod file (no device needed)."""
    import zipfile, io, hashlib
    path = args.cod_file
    with open(path, 'rb') as f:
        raw = f.read()
    print("%s: %d bytes" % (path, len(raw)))

    entries = []
    if raw[:2] == b'PK':
        zf = zipfile.ZipFile(io.BytesIO(raw))
        for name in zf.namelist():
            entries.append((name, zf.read(name)))
    else:
        entries.append((os.path.basename(path), raw))

    for name, data in entries:
        code, sigs = cod_parse_sigs(data)
        sha1 = hashlib.sha1(code).hexdigest()[:16]
        print("\n  %s: %d code bytes (SHA1 %s…), %d signatures" % (name, len(code), sha1, len(sigs)))
        for ki, sd in sigs:
            kn = COD_KEY_NAMES.get(ki, '?')
            print("    Key 0x%X %s — %d-byte sig" % (ki, kn, len(sd)))
    return 0


def cmd_cod_strip(bb, args):
    """Strip all signatures from a .cod file (handles ZIP-container cods)."""
    import zipfile, io
    path = args.cod_file
    with open(path, 'rb') as f:
        raw = f.read()

    only_list = None
    if getattr(args, 'only', None):
        only_list = [s.strip() for s in args.only.split(',') if s.strip()]

    def _entry_matches_only(name, only):
        if only is None:
            return True
        base = name.rsplit('/', 1)[-1]
        if base.endswith('.cod'):
            base = base[:-4]
        for suf in only:
            # match "-2" against "net_rim_crypto-2" and bare "-2.cod"
            if base.endswith(suf):
                return True
            if suf == base:
                return True
        return False

    if raw[:2] == b'PK':
        zin = zipfile.ZipFile(io.BytesIO(raw))
        buf = io.BytesIO()
        total_stripped = 0
        stripped_names = []
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED) as zout:
            for name in zin.namelist():
                data = zin.read(name)
                code, sigs = cod_parse_sigs(data)
                if sigs and _entry_matches_only(name, only_list):
                    total_stripped += len(sigs)
                    stripped_names.append(name)
                    zout.writestr(name, code)
                else:
                    zout.writestr(name, data)
        if not total_stripped:
            print("No matching signatures found in %s" % path)
            return 0
        out = args.output or (path.replace('.cod', '-stripped.cod'))
        with open(out, 'wb') as f:
            f.write(buf.getvalue())
        print("Stripped %d sigs across %d sibs (%s) → %s" % (
            total_stripped, len(stripped_names), ','.join(stripped_names), out))
        return 0

    code, sigs = cod_parse_sigs(raw)
    if not sigs:
        print("No signatures found in %s" % path)
        return 0
    out = args.output or (path.replace('.cod', '-stripped.cod'))
    with open(out, 'wb') as f:
        f.write(code)
    print("Stripped %d sigs, wrote %d bytes → %s" % (len(sigs), len(code), out))
    return 0


def cmd_cod_patch_verifier(bb, args):
    """Patch net_rim_crypto-2.cod `CodeModuleSignatureVerifier.checkModuleSignature`
    to always return true, so the module boots when any sibling's sigs are stripped.

    Validated on device 2026-12-09: without this patch, stripping ANY sibling's
    sigs produces a boot-time NPE before browser opens (runtime per-sibling trust
    state consumer dereferences null). With this patch, the sig-stripped bundle
    boots clean (599-entry module store, VM 7.1.4.74).

    Anchor sequence (9 bytes, unique in sib-2):
      `0e 38 96 03 23 18 38 39 08`
      = enter, iload_1, ifne +3, iconst_0, ireturn, iload_1, iload_2, invokestatic_lib

    Patched to:
      `0e 2c 18 03 23 18 38 39 08`
      = enter, iconst_1, ireturn, (unreachable leftovers)
    """
    import zipfile, io
    anchor = bytes.fromhex("0e3896032318383908")
    patched = bytes.fromhex("0e2c18032318383908")
    assert len(anchor) == len(patched)

    path = args.cod_file
    with open(path, 'rb') as f:
        raw = f.read()

    def _patch_one_sib(data):
        hits = []
        start = 0
        while True:
            i = data.find(anchor, start)
            if i < 0:
                break
            hits.append(i)
            start = i + 1
        if len(hits) != 1:
            return None, hits
        out = bytearray(data)
        out[hits[0]:hits[0] + len(patched)] = patched
        return bytes(out), hits

    if raw[:2] == b'PK':
        zin = zipfile.ZipFile(io.BytesIO(raw))
        buf = io.BytesIO()
        patched_any = False
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED) as zout:
            for name in zin.namelist():
                data = zin.read(name)
                if name.endswith("-2.cod"):
                    new_data, hits = _patch_one_sib(data)
                    if new_data is None:
                        print("sib %s: %d anchor hits (need exactly 1), skipping" % (name, len(hits)))
                        zout.writestr(name, data)
                    else:
                        print("sib %s: patched at 0x%X" % (name, hits[0]))
                        zout.writestr(name, new_data)
                        patched_any = True
                else:
                    zout.writestr(name, data)
        if not patched_any:
            print("No sib-2 verifier anchor found — nothing patched")
            return 1
        out_path = args.output or path.replace('.cod', '-vbp.cod')
        with open(out_path, 'wb') as f:
            f.write(buf.getvalue())
        print("Wrote %s (%d bytes)" % (out_path, len(buf.getvalue())))
        return 0

    new_data, hits = _patch_one_sib(raw)
    if new_data is None:
        print("Bare cod: %d anchor hits (need exactly 1), aborting" % len(hits))
        return 1
    out_path = args.output or path.replace('.cod', '-vbp.cod')
    with open(out_path, 'wb') as f:
        f.write(new_data)
    print("Patched at 0x%X → %s" % (hits[0], out_path))
    return 0


def cmd_cod_sign(bb, args):
    """Add dummy signatures to a .cod file (format-valid, crypto-invalid)."""
    path = args.cod_file
    with open(path, 'rb') as f:
        raw = f.read()
    code, existing = cod_parse_sigs(raw)

    keys_to_add = []
    for ks in args.keys.split(','):
        ks = ks.strip()
        ki = int(ks, 0) if ks.startswith('0x') or ks.startswith('0X') else int(ks)
        keys_to_add.append(ki)

    new_sigs = list(existing)
    existing_keys = {ki for ki, _ in existing}
    for ki in keys_to_add:
        if ki in existing_keys:
            print("Key 0x%X already present, skipping" % ki)
            continue
        new_sigs.append((ki, b'\x00' * 128))
        print("Added dummy sig for key 0x%X" % ki)

    result = code + cod_build_sigs(new_sigs)
    out = args.output or path
    with open(out, 'wb') as f:
        f.write(result)
    print("Wrote %d bytes (%d sigs) → %s" % (len(result), len(new_sigs), out))
    return 0


def main():
    ap = argparse.ArgumentParser(description="BB 9900 root tool — probe + NVS + flash")
    sub = ap.add_subparsers(dest='verb')

    sub.add_parser('probe', help='Detect USB mode')
    sub.add_parser('bootrom', help='Full BootROM probe')
    sub.add_parser('bootrom-sm', help='SetMode-first BootROM probe')
    sub.add_parser('channels', help='Enumerate OS session channels')
    sub.add_parser('bypass', help='RIM Bypass channel + loader opcodes')
    sub.add_parser('bypass-nvs', help='Comprehensive NVS read via Bypass (4 strategies)')
    sub.add_parser('jl-loader', help='JavaLoader + loader opcodes')
    sub.add_parser('nvdump', help='NVS dump on each channel')
    sub.add_parser('info', help='Device info via JavaLoader')
    sub.add_parser('jvm-modules', help='List JVM modules and threads via JVM Debug')
    p = sub.add_parser('jvm-read', help='Read JVM object at address via JVM Debug')
    p.add_argument('address', help='Address (hex with 0x prefix)')
    sub.add_parser('jvm-probe', help='Probe all unknown JVM Debug commands')
    sub.add_parser('quick-test', help='Quick connectivity + SelectMode test')
    p = sub.add_parser('brute-bootrom', help='One-command-per-boot BootROM brute probe')
    p.add_argument('--start', default='0', help='Start from command index N')

    p = sub.add_parser('desktop', help='Read Desktop databases')
    p.add_argument('--db', help='Database ID to read (omit for summary)')

    p = sub.add_parser('cod-info', help='Show .cod signing info (offline)')
    p.add_argument('cod_file', help='Path to .cod file')
    p = sub.add_parser('cod-strip', help='Strip signatures from .cod (offline)')
    p.add_argument('cod_file', help='Path to .cod file')
    p.add_argument('-o', '--output', help='Output path (default: -stripped.cod)')
    p.add_argument('--only', help='Comma-separated list of sibling names to strip (e.g. "-2,-10"); others keep their sigs. Match is by suffix of ZIP entry name.')
    p = sub.add_parser('cod-patch-verifier', help='Patch sib-2 checkModuleSignature to always-return-true (verifier bypass for sig-strip loads)')
    p.add_argument('cod_file', help='Path to net_rim_crypto.cod')
    p.add_argument('-o', '--output', help='Output path (default: -vbp.cod)')
    p = sub.add_parser('cod-sign', help='Add dummy signatures to .cod (offline)')
    p.add_argument('cod_file', help='Path to .cod file')
    p.add_argument('-k', '--keys', default='0x33,0x545252', help='Comma-separated key IDs')
    p.add_argument('-o', '--output', help='Output path (default: overwrite)')

    args = ap.parse_args()
    if not args.verb:
        ap.print_help()
        return 0

    offline_verbs = {'cod-info', 'cod-strip', 'cod-sign', 'cod-patch-verifier'}
    bb = None if args.verb in offline_verbs else BB9900(verbose=True)

    verbs = {
        'probe':          cmd_probe,
        'bootrom':        cmd_bootrom,
        'bootrom-sm':     cmd_bootrom_setmode_first,
        'channels':       cmd_channels,
        'bypass':         cmd_bypass,
        'bypass-nvs':     cmd_bypass_nvs,
        'jl-loader':      cmd_jl_loader,
        'nvdump':         cmd_nvdump,
        'info':           cmd_info,
        'jvm-modules':    cmd_jvm_modules,
        'jvm-read':       cmd_jvm_read,
        'jvm-probe':      cmd_jvm_probe,
        'quick-test':     cmd_quick_test,
        'brute-bootrom':  cmd_brute_bootrom,
        'desktop':        cmd_desktop,
        'cod-info':       cmd_cod_info,
        'cod-strip':      cmd_cod_strip,
        'cod-patch-verifier': cmd_cod_patch_verifier,
        'cod-sign':       cmd_cod_sign,
    }

    return verbs[args.verb](bb, args)


if __name__ == '__main__':
    sys.exit(main() or 0)
