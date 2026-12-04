#!/usr/bin/env python3 -u
"""Probe BbDevMgr channel protocol with ChannelPacket framing.

Phase 1 (raw bulk without framing) crashes the USB endpoint — SKIP.
All probes use Barry ChannelPacket [socket u16][size u16][data] framing.

BbDevMgr opcodes (from BbDevMgr.exe opcode table @0x470840):
  1  INFO_REQUEST
  2  INFO_REPLY
  3  CHANNEL_OPEN_REQUEST(channel_name)
  6  CHANNEL_OPEN_READY
  10 CHANNEL_AUTH_CHALLENGE
  18 QUERY_INFO_REQUEST
  23 INFO_EXTENDED_REQUEST
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02

def find_dev():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        print('No device at 0FCA:8004')
        sys.exit(1)
    return d

def init_dev():
    d = find_dev()
    d.reset()
    time.sleep(4)
    d = find_dev()
    try:
        if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
    except Exception: pass
    usb.util.claim_interface(d, 0)
    print('Claimed device', flush=True)
    return d

def tx(d, data, label=''):
    print('TX[%s] %s (%d)' % (label, data[:60].hex(), len(data)), flush=True)
    d.write(EP_OUT, data, timeout=3000)

def rx(d, label='', timeout=3000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        print('RX[%s] %s (%d)' % (label, r[:60].hex(), len(r)), flush=True)
        return r
    except Exception as e:
        print('RX[%s] %s' % (label, e), flush=True)
        return None

def drain(d, label, timeout=1000, n=5):
    res = []
    for i in range(n):
        r = rx(d, '%s-%d' % (label, i), timeout)
        if r is None: break
        res.append(r)
    return res

def pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def barry_init(d):
    tx(d, pkt(0, b'\x00'), 'intro')
    rx(d, 'intro')
    for attr in [0x04, 0x08, 0x0A, 0x0C, 0x10, 0x14, 0x20]:
        tx(d, pkt(0, bytes([0x05, attr])), 'a%02X' % attr)
        rx(d, 'a%02X' % attr, 2000)

def select_mode(d, name):
    name_bytes = name.encode() + b'\x00'
    padded = name_bytes + b'\x00' * (16 - len(name_bytes))
    tx(d, pkt(0, bytes([0x07]) + padded + b'\x01'), 'sel:%s' % name)
    drain(d, 'sel', 3000)

def open_socket(d, sock):
    tx(d, pkt(0, bytes([0x0F, 0x01, sock, 0x00, 0x00])), 'open:%d' % sock)
    drain(d, 'open', 3000)

def try_send(d, sock, data, label):
    print('\n--- %s ---' % label, flush=True)
    try:
        tx(d, pkt(sock, data), label)
        return drain(d, label, 2000, 5)
    except Exception as e:
        print('ERROR: %s' % e, flush=True)
        return []

# ================================================================
def phase_bypass(d):
    """RIM Bypass (socket 8) — the loader's transport channel."""
    print('\n' + '='*60, flush=True)
    print('PHASE A: RIM Bypass + BbDevMgr opcodes', flush=True)
    print('='*60, flush=True)

    barry_init(d)
    select_mode(d, 'RIM Bypass')
    open_socket(d, 8)

    # 1. Try BbDevMgr INFO_REQUEST (opcode 1)
    try_send(d, 8, bytes([0x01]), 'INFO_REQUEST')

    # 2. INFO_EXTENDED_REQUEST (opcode 23)
    try_send(d, 8, bytes([0x17]), 'INFO_EXT')

    # 3. QUERY_INFO_REQUEST (opcode 18)
    try_send(d, 8, bytes([0x12]), 'QUERY_INFO')

    # 4. CHANNEL_OPEN_REQUEST with names, multiple formats
    for name in ['DesktopMgr', 'RIMDeviceConfig', 'RIMDeviceFileAccess']:
        # Format A: [op=3][chan_id u16][name\0]
        nb = name.encode() + b'\x00'
        try_send(d, 8, bytes([0x03]) + struct.pack('<H', 1) + nb,
                 'OPEN-A %s' % name)
        # Format B: [op=3][name\0]
        try_send(d, 8, bytes([0x03]) + nb, 'OPEN-B %s' % name)
        # Format C: [op=3][len u16][name\0]
        try_send(d, 8, bytes([0x03]) + struct.pack('<H', len(nb)) + nb,
                 'OPEN-C %s' % name)
        # Format D: [op=3][len u32][name\0]
        try_send(d, 8, bytes([0x03]) + struct.pack('<I', len(nb)) + nb,
                 'OPEN-D %s' % name)

    # 5. HELLO (0x64) — the loader handshake
    r = try_send(d, 8, bytes([0x64]), 'HELLO')
    for resp in r:
        if len(resp) >= 5 and resp[4] == 0x65:
            print('>>> HELLO_ACK!!! <<<', flush=True)
            try_send(d, 8, bytes([0x92]), 'NVS after HELLO')
            return True

    # 6. Try the full JL-style StartStream on Bypass
    # SetUnknown1 then data
    try_send(d, 8, bytes([0x70, 0x00, 0x00, 0x01, 0x00]), 'SU1-cmd')
    try_send(d, 8, bytes([0x00]), 'SU1-data')

    # 7. Try connection type 0xE02 as the first packet
    try_send(d, 8, struct.pack('<H', 0x0E02), 'ConnType')

    # 8. Try DeviceInfo (0x71) directly
    try_send(d, 8, bytes([0x71]), 'DeviceInfo')

    # 9. Try NVS (0x92) directly
    try_send(d, 8, bytes([0x92]), 'NVS')

    return False


def phase_desktop(d):
    """RIM Desktop (socket 7) — the database/desktop channel."""
    print('\n' + '='*60, flush=True)
    print('PHASE B: RIM Desktop + BbDevMgr opcodes', flush=True)
    print('='*60, flush=True)

    barry_init(d)
    select_mode(d, 'RIM Desktop')
    open_socket(d, 7)

    try_send(d, 7, bytes([0x01]), 'DT INFO_REQUEST')
    for name in ['DesktopMgr', 'RIMDeviceConfig']:
        try_send(d, 7, bytes([0x03]) + struct.pack('<H', 1) + name.encode() + b'\x00',
                 'DT OPEN-A %s' % name)
    try_send(d, 7, bytes([0x64]), 'DT HELLO')
    try_send(d, 7, bytes([0x92]), 'DT NVS')


def phase_bypass_full_jl(d):
    """RIM Bypass with a full JL handshake (HELLO+ACK) first, then loader opcodes."""
    print('\n' + '='*60, flush=True)
    print('PHASE C: RIM Bypass + full JL handshake', flush=True)
    print('='*60, flush=True)

    barry_init(d)
    select_mode(d, 'RIM_JavaLoader')
    open_socket(d, 5)

    # JL HELLO
    r = try_send(d, 5, bytes([0x64]), 'JL-HELLO')
    got_hello = False
    for resp in r:
        if len(resp) >= 5 and resp[4] == 0x65:
            print('>>> JL HELLO_ACK on socket 5 <<<', flush=True)
            got_hello = True
            break

    if got_hello:
        # Now try loader opcodes on the JL channel
        try_send(d, 5, bytes([0x71]), 'JL DeviceInfo')
        try_send(d, 5, bytes([0x92]), 'JL NVS')
        try_send(d, 5, bytes([0x89]), 'JL RecoverFlash')


def phase_bypass_4byte(d):
    """RIM Bypass with 4-byte loader header framing."""
    print('\n' + '='*60, flush=True)
    print('PHASE D: RIM Bypass + 4-byte loader headers', flush=True)
    print('='*60, flush=True)

    barry_init(d)
    select_mode(d, 'RIM Bypass')
    open_socket(d, 8)

    # 4-byte header: [opcode][flags][u16 size]
    try_send(d, 8, bytes([0x64, 0x00, 0x05, 0x00]), '4B HELLO')
    try_send(d, 8, bytes([0x71, 0x00, 0x05, 0x00]), '4B DeviceInfo')
    try_send(d, 8, bytes([0x92, 0x00, 0x05, 0x00]), '4B NVS')

    # Also try reversed (flags first)
    try_send(d, 8, bytes([0x00, 0x64, 0x05, 0x00]), '4B-rev HELLO')
    try_send(d, 8, bytes([0x00, 0x92, 0x05, 0x00]), '4B-rev NVS')


def phase_bypass_cfp(d):
    """RIM Bypass with CFP-style command framing (from BootROM protocol)."""
    print('\n' + '='*60, flush=True)
    print('PHASE E: RIM Bypass + CFP-style commands', flush=True)
    print('='*60, flush=True)

    barry_init(d)
    select_mode(d, 'RIM Bypass')
    open_socket(d, 8)

    # CFP uses: [cmd][mode][pid u16][data]
    # Try CMD_PING, CMD_READ_METRICS, CMD_PASSWORD
    for cmd, name in [(0x00, 'PING'), (0x01, 'READ_METRICS'), (0x05, 'PASSWORD')]:
        try_send(d, 8, bytes([cmd, 0xFF]) + struct.pack('<H', 0), 'CFP %s' % name)


def phase_bypass_brute(d):
    """RIM Bypass — sweep first byte 0x00-0xFF for any response."""
    print('\n' + '='*60, flush=True)
    print('PHASE F: RIM Bypass first-byte sweep 0x00-0xFF', flush=True)
    print('='*60, flush=True)

    barry_init(d)
    select_mode(d, 'RIM Bypass')
    open_socket(d, 8)

    responsive = []
    for b in range(0x100):
        # Skip known blacklisted commands
        try:
            tx(d, pkt(8, bytes([b])), 'b%02X' % b)
            r = rx(d, 'b%02X' % b, 800)
            if r is not None:
                # Check if response is more than just transport ACK
                if len(r) >= 5:
                    cmd = r[4] if len(r) > 4 else -1
                    sock = struct.unpack_from('<H', r, 0)[0] if len(r) >= 2 else -1
                    if sock == 8:  # Response on our socket, not socket 0
                        responsive.append((b, r))
                        print('>>> RESPONSE on socket 8 for byte 0x%02X: %s <<<' %
                              (b, r.hex()), flush=True)
                    elif cmd != 0x13:  # Not just transport ACK
                        responsive.append((b, r))
                        print('>>> NON-ACK response for byte 0x%02X: cmd=0x%02X %s <<<' %
                              (b, cmd, r.hex()), flush=True)
        except Exception as e:
            print('ERR b%02X: %s' % (b, e), flush=True)
            # Reconnect if endpoint died
            try:
                usb.util.release_interface(d, 0)
            except: pass
            d = init_dev()
            barry_init(d)
            select_mode(d, 'RIM Bypass')
            open_socket(d, 8)
            continue

    if responsive:
        print('\n=== RESPONSIVE BYTES ===', flush=True)
        for b, r in responsive:
            print('  0x%02X: %s' % (b, r.hex()), flush=True)
    else:
        print('\nNo responses beyond transport ACK on socket 8', flush=True)

    return responsive


def main():
    d = init_dev()

    phase_bypass(d)

    try: usb.util.release_interface(d, 0)
    except: pass
    d = init_dev()
    phase_desktop(d)

    try: usb.util.release_interface(d, 0)
    except: pass
    d = init_dev()
    phase_bypass_full_jl(d)

    try: usb.util.release_interface(d, 0)
    except: pass
    d = init_dev()
    phase_bypass_4byte(d)

    try: usb.util.release_interface(d, 0)
    except: pass
    d = init_dev()
    phase_bypass_cfp(d)

    try: usb.util.release_interface(d, 0)
    except: pass
    d = init_dev()
    phase_bypass_brute(d)

    try: usb.util.release_interface(d, 0)
    except: pass
    print('\nALL PHASES DONE', flush=True)

if __name__ == '__main__':
    main()
