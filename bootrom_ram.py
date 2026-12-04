#!/usr/bin/env python3
"""BootROM RAM write exploration — probe CMD_WRITE_RAM_SETUP/WRITE/VERIFY/EXECUTE."""
import usb.core, usb.util, time, struct, sys

EP_IN = 0x82
EP_OUT = 0x02

print("Waiting for BootROM (0fca:0001)...")
print("Pull battery, wait 3s, reinsert (USB stays connected)")

was_present = usb.core.find(idVendor=0x0FCA) is not None
if was_present:
    print("Device present — waiting for disconnect...")
    while usb.core.find(idVendor=0x0FCA) is not None:
        time.sleep(0.2)
    print("Disconnected! Reinsert battery now...")

t0 = time.time()
while time.time() - t0 < 120:
    d = usb.core.find(idVendor=0x0FCA, idProduct=0x0001)
    if d:
        print('BOOTROM! (%.1fs)' % (time.time()-t0))
        break
    time.sleep(0.15)
else:
    print('Timeout')
    sys.exit(1)

try:
    if d.is_kernel_driver_active(0):
        d.detach_kernel_driver(0)
except: pass
usb.util.claim_interface(d, 0)

pkt_id = [0]

def cfp(cmd, mode, data=b''):
    size = len(data) + 8
    pkt = struct.pack('<HH', 0, size) + bytes([cmd, mode]) + struct.pack('<H', pkt_id[0]) + data
    pkt_id[0] += 1
    return pkt

def tx(data, label=''):
    d.write(EP_OUT, data, timeout=2000)
    print('TX[%s] %s' % (label, data.hex()))

def rx(label='', timeout=2000):
    try:
        r = bytes(d.read(EP_IN, 0x10000, timeout=timeout))
        print('RX[%s] %s (%d)' % (label, r.hex(), len(r)))
        return r
    except Exception as e:
        print('RX[%s] %s' % (label, e))
        return None

def drain(label='', timeout=1000, max_pkts=5):
    results = []
    for i in range(max_pkts):
        r = rx('%s-%d' % (label, i), timeout=timeout)
        if r is None:
            break
        results.append(r)
    return results

# Phase 1: SetMode + handshake
print('\n=== Init: SetMode + handshake ===')
tx(cfp(0x07, 0xFF, b'RIM-BootLoader\x00\x00\x01'), 'SetMode')
drain('SetMode', timeout=3000)

tx(cfp(0x0A, 0x01), 'GetPwdInfo')
drain('GetPwdInfo')

print('\n=== Probe all CFP command codes (read-only) ===')
# From session29: CMD_PING=1, CMD_READ_METRICS=2?, CMD_EXIT=3?,
# CMD_FRESHNESS_SEAL=4?, CMD_WRITE_RAM=5?, CMD_EXECUTE_RAM=6?,
# CMD_PASSWORD=7?, CMD_CHANGE_BPS=8?, CMD_DEVICE_NUKE=9?,
# CMD_WRITE_RAM_SETUP=A?, CMD_WRITE_RAM_VERIFY=B?
# Actually the command enum is not sequential to the CFP cmd bytes.
# The CFP cmd bytes from bb-usbdl are:
# 0x01=Ping, 0x03=Reboot, 0x05=GetVar, 0x07=SetMode, 0x0A=GetPwdInfo,
# 0x0F=SendPwd, 0x13=ReadyForData
# The RAM write cmds have DIFFERENT opcodes. Let me brute-force 0x00-0x20.

for cmd in range(0x20):
    if cmd in (0x01, 0x05, 0x07, 0x0A, 0x0F):
        continue  # skip known cmds
    try:
        tx(cfp(cmd, 0x01), 'cmd:0x%02X' % cmd)
        r = rx('cmd:0x%02X' % cmd, timeout=1500)
        if r:
            resp_cmd = r[4] if len(r) >= 5 else -1
            if resp_cmd not in (0x00,):
                print('  >>> cmd 0x%02X -> response cmd 0x%02X' % (cmd, resp_cmd))
    except Exception as e:
        print('  cmd 0x%02X error: %s' % (cmd, e))
        # Try to recover
        try:
            d.clear_halt(EP_OUT)
            d.clear_halt(EP_IN)
        except: pass

print('\n=== Try ReadMetrics (from session29 — exact cmd byte unknown) ===')
# In Loader.exe, CMD_READ_METRICS reads device info
# Try the GetVariable cmd (0x05) with mode=1 and various data payloads
for var_id in range(8):
    payload = struct.pack('<I', var_id)
    tx(cfp(0x05, 0x01, payload), 'GetVar:%d' % var_id)
    r = rx('GetVar:%d' % var_id, timeout=1500)
    if r and len(r) > 12:
        print('  >>> Variable %d has data! (%d bytes)' % (var_id, len(r)))

print('\n=== SetMode table from SetModeSuccess reply ===')
# The SetMode reply included a table: 01 fc0700 02 fc0700 03 010000 04 010000
# This describes available modes. Let me try mode 2 (RIM-RAMLoader):
print('Trying SetMode(2) RIM-RAMLoader...')
tx(cfp(0x07, 0xFF, b'RIM-RAMLoader\x00\x00\x00\x01'), 'SetMode-RAM')
replies = drain('SetMode-RAM', timeout=3000)
for r in replies:
    if len(r) >= 5:
        cmd = r[4]
        if cmd == 0x08:
            print('  >>> RIM-RAMLoader ACCEPTED!')
        elif cmd == 0x09:
            print('  -> RIM-RAMLoader rejected')

usb.util.release_interface(d, 0)
print('\nDONE')
