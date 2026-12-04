#!/usr/bin/env python3 -u
"""Try CHANNEL_OPEN_REQUEST with different channel name formats.
Each attempt resets USB to avoid stale state.
"""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02

OPCODE_NAMES = {
    0x00: 'RESET_REPLY', 0x01: 'INFO_REQUEST', 0x02: 'INFO_REPLY',
    0x03: 'CHANNEL_OPEN_REQUEST', 0x04: 'CHANNEL_OPEN_ACK',
    0x05: 'CHANNEL_OPEN_NAK', 0x06: 'CHANNEL_OPEN_READY',
    0x0A: 'CHANNEL_AUTH_CHALLENGE', 0x0B: 'CHANNEL_AUTH_RESPONSE',
    0x0C: 'CHANNEL_AUTH_SUCCESS', 0x0D: 'CHANNEL_AUTH_FAILURE',
    0x10: 'DEVICE_FAILURE', 0x11: 'AUTH_RESPONSE_NO_UI',
    0x15: 'CHANNEL_AUTH_CHALLENGE2',
}

def pkt(sock, data):
    return struct.pack('<HH', sock, 4 + len(data)) + data

def reset_device():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if d:
        try: d.reset()
        except: pass
    time.sleep(3)

def open_device():
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not d:
        return None
    try: d.set_configuration()
    except: pass
    try:
        if d.is_kernel_driver_active(0): d.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(d, 0)
    return d

def tx(d, data):
    d.write(EP_OUT, data, timeout=2000)

def rx(d, timeout=3000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        return r
    except:
        return None

def rx_all(d, timeout=3000, max_reads=5):
    results = []
    for _ in range(max_reads):
        r = rx(d, timeout)
        if r is None: break
        results.append(r)
    return results

def try_channel_open(name_bytes, fmt_label):
    """Do full handshake then CHANNEL_OPEN_REQUEST with the given payload."""
    reset_device()
    d = open_device()
    if not d:
        print('  %s: NO DEVICE' % fmt_label)
        return

    try:
        # INFO_REQUEST
        tx(d, pkt(0, bytes([0x01])))
        r = rx(d, 3000)
        if not r or (len(r) > 4 and r[4] != 0x02):
            print('  %s: No INFO_REPLY' % fmt_label)
            return

        # QUERY_INFO_REQUEST
        tx(d, pkt(0, bytes([0x12])))
        r = rx(d, 3000)

        # CHANNEL_OPEN_REQUEST with our payload
        payload = bytes([0x03]) + name_bytes
        tx(d, pkt(0, payload))

        replies = rx_all(d, 5000)
        if not replies:
            print('  %s: NO REPLY' % fmt_label)
            return

        for i, r in enumerate(replies):
            op = r[4] if len(r) > 4 else -1
            opname = OPCODE_NAMES.get(op, '0x%02X' % op)
            print('  %s [%d]: %s data=%s' % (fmt_label, i, opname, r.hex()))

            if op == 0x0A:  # AUTH_CHALLENGE
                print('    *** AUTH_CHALLENGE received! Challenge=%s ***' % r[5:].hex())
                # Try to read more
                more = rx_all(d, 3000)
                for j, m in enumerate(more):
                    mop = m[4] if len(m) > 4 else -1
                    print('    Follow-up[%d]: %s data=%s' % (j, OPCODE_NAMES.get(mop, '0x%02X' % mop), m.hex()))
                return 'AUTH_CHALLENGE'

            if op == 0x05:  # NAK
                print('    Channel rejected')
                return 'NAK'

            if op == 0x06:  # READY
                print('    *** CHANNEL READY (no auth!) ***')
                return 'READY'

    except usb.core.USBError as e:
        print('  %s: USB error: %s' % (fmt_label, e))
    except Exception as e:
        print('  %s: Error: %s' % (fmt_label, e))
    finally:
        try: usb.util.release_interface(d, 0)
        except: pass

# Test formats:
# Format A: [0x03] alone (already proven → ACK then die)
# Format B: [0x03][ch_id u8][name\0]
# Format C: [0x03][ch_id u16 LE][name_len u16 LE][name\0]
# Format D: [0x03][ch_id u16 LE][GUID 16B]
# Format E: [0x03][name\0] only

channel_names = [
    b'DesktopMgr',
    b'RIMDeviceConfig',
    b'BlackBerry_Backup',
    b'DeviceManager',
    b'default',
]

print('=== Format B: [0x03][ch_id=1 u8][name\\0] ===')
for name in channel_names[:3]:
    payload = struct.pack('B', 1) + name + b'\x00'
    try_channel_open(payload, 'B:%s' % name.decode())

print('\n=== Format C: [0x03][ch_id=1 u16][name_len u16][name\\0] ===')
for name in channel_names[:3]:
    payload = struct.pack('<HH', 1, len(name) + 1) + name + b'\x00'
    try_channel_open(payload, 'C:%s' % name.decode())

print('\n=== Format E: [0x03][name\\0] only ===')
for name in channel_names[:3]:
    payload = name + b'\x00'
    try_channel_open(payload, 'E:%s' % name.decode())

print('\n=== Format F: [0x03][name_len u8][name\\0] ===')
for name in channel_names[:3]:
    payload = struct.pack('B', len(name) + 1) + name + b'\x00'
    try_channel_open(payload, 'F:%s' % name.decode())

# Also try the known GUIDs from BbDevMgr.exe
print('\n=== Format G: [0x03][GUID LE 16B] ===')
# Entry 0: {EE7F6B66-AC97-41CF-bd88372ddb786db6}
guid0 = struct.pack('<IHH', 0xEE7F6B66, 0xAC97, 0x41CF) + bytes.fromhex('bd88372ddb786db6')
try_channel_open(guid0, 'G:GUID0')
# Entry 1: {4B66DD3F-2E6E-4F7C-b38ce32608820825}
guid1 = struct.pack('<IHH', 0x4B66DD3F, 0x2E6E, 0x4F7C) + bytes.fromhex('b38ce32608820825')
try_channel_open(guid1, 'G:GUID1')

print('\nDONE')
