#!/usr/bin/env python3 -u
"""JVM Debug raw dump — read ALL responses to understand the protocol."""
import usb.core, usb.util, struct, sys, time

EP_IN = 0x82; EP_OUT = 0x02
dev = None

def find_dev():
    global dev
    dev = usb.core.find(idVendor=0x0FCA, idProduct=0x8004)
    if not dev: sys.exit('No device')
    try: dev.set_configuration()
    except: pass
    try: dev.detach_kernel_driver(0)
    except: pass
    usb.util.claim_interface(dev, 0)

def tx(p, l=''):
    dev.write(EP_OUT, p, timeout=2000)
    if l: print('>>> TX[%s] (%d): %s' % (l, len(p), p.hex()), flush=True)

def rx_all(timeout=3000):
    """Read all available packets, print each one."""
    packets = []
    while True:
        try:
            r = bytes(dev.read(EP_IN, 0x10000, timeout=timeout))
            ps = r[0] | (r[1] << 8)
            sz = r[2] | (r[3] << 8)
            packets.append(r)
            print('    <<< RX sock=%d size=%d (%d raw): %s' % (ps, sz, len(r), r.hex()), flush=True)
            timeout = 1000  # shorter timeout for subsequent reads
        except:
            break
    return packets

find_dev()
print('Claimed', flush=True)
tx(b'\x00\x00\x10\x00\x01\xff\x00\x00\xa8\x18\xda\x8d\x6c\x02\x00\x00')
rx_all(2000)
for h in ['00000e0005000000000414000100', '00000e0005000001000408000400',
          '00000e0005000002000408000200', '00000e0005000003000404000500',
          '00000e0005000004000404000600', '00000e0005000005000404000700',
          '00000e0005000006000404000800']:
    tx(bytes.fromhex(h))
rx_all(3000)

# Select JVMDebug
print('\n=== SELECT ===', flush=True)
tx(struct.pack('<HHBHB', 0, 24, 0x07, 0x00FF, 1) + b'RIM_JVMDebug\x00\x00\x00\x00', 'select')
rx_all(3000)

# Open socket
print('\n=== OPEN ===', flush=True)
S = 6  # from select response
tx(struct.pack('<HHBHB', 0, 8, 0x0A, S, 1), 'open')
rx_all(3000)

# Wait for OnOpen drain
time.sleep(0.5)
print('\n=== DRAIN ===', flush=True)
rx_all(2000)

# Init: Unknown01 (0x53)
print('\n=== INIT (0x53) ===', flush=True)
tx(struct.pack('<HH', S, 7) + struct.pack('>HB', 1, 0x53), 'init')
rx_all(5000)

# GetStatus (0x06) — simple command
print('\n=== GetStatus (0x06) ===', flush=True)
tx(struct.pack('<HH', S, 7) + struct.pack('>HB', 1, 0x06), 'status')
rx_all(3000)

# GetThreadsList (0x08)
print('\n=== GetThreadsList (0x08) ===', flush=True)
tx(struct.pack('<HH', S, 7) + struct.pack('>HB', 1, 0x08), 'threads')
rx_all(3000)

# GetConsoleMessage (0x40)
print('\n=== GetConsoleMessage (0x40) ===', flush=True)
tx(struct.pack('<HH', S, 7) + struct.pack('>HB', 1, 0x40), 'console')
rx_all(3000)

# Memory Read 0x50 with addr=0
print('\n=== MemoryRead (0x50) addr=0 ===', flush=True)
tx(struct.pack('<HH', S, 11) + struct.pack('>HBI', 5, 0x50, 0), 'mem0')
rx_all(3000)

# GetModulesList (0x8D) with offset=0
print('\n=== GetModulesList (0x8D) offset=0 ===', flush=True)
tx(struct.pack('<HH', S, 11) + struct.pack('>HBI', 5, 0x8D, 0), 'mods')
rx_all(5000)

# Try 0x51 with addr+data (potential write)
print('\n=== Write Probe (0x51) ===', flush=True)
tx(struct.pack('<HH', S, 15) + struct.pack('>HBI', 9, 0x51, 0) + b'\x00\x00\x00\x00', 'write51')
rx_all(3000)

# Unknown06 (0x44) with param=0
print('\n=== Unknown06 (0x44) param=0 ===', flush=True)
tx(struct.pack('<HH', S, 11) + struct.pack('>HBI', 5, 0x44, 0), 'unk06')
rx_all(3000)

# Unknown09 (0x33) with param=0x09
print('\n=== Unknown09 (0x33) param=9 ===', flush=True)
tx(struct.pack('<HH', S, 11) + struct.pack('>HBI', 5, 0x33, 9), 'unk09')
rx_all(3000)

# Close
print('\n=== CLOSE ===', flush=True)
tx(struct.pack('<HHBHB', 0, 8, 0x0B, S, 0))
rx_all(2000)
try: usb.util.release_interface(dev, 0)
except: pass
print('\nALL DONE', flush=True)
