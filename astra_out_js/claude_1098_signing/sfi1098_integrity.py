#!/usr/bin/env python3
"""1098 SFI structural/integrity inventory: headers, code/load blocks, hash table runs,
CFP signature records (signed vs all-0xFF), and .osbl_2m comparison."""
import struct, re, hashlib, os

SFI = 'firmware/UMTS/rim0x07001204.sfi'
HDR = 0x14
d = open(SFI, 'rb').read()

def f2v(o): return 0x40000000 + o - HDR
def v2f(v): return v - 0x40000000 + HDR

print(f'SFI size = 0x{len(d):x} ({len(d)} B) sha256={hashlib.sha256(d).hexdigest()}')

# --- RIM header at 0x200
print('\n== RIM header at file 0x200 ==')
words = struct.unpack('<16I', d[0x200:0x240])
for i, w in enumerate(words):
    print(f'  0x{0x200+i*4:03x}: 0x{w:08x}')
print(f'  0x248: 0x{struct.unpack("<I", d[0x248:0x24c])[0]:x}  (record block offset)')
print(f'  0x24c: 0x{struct.unpack("<I", d[0x24c:0x250])[0]:x}  (record block len)')
print(f'  0x250: 0x{struct.unpack("<I", d[0x250:0x254])[0]:08x}')

# --- version/counts block at 0x2a8
print('\n== version/counts block at 0x2a8 ==')
print('  version:', d[0x2a8:0x2b4].rstrip(b'\0').decode('latin1'))
vals = struct.unpack('<8I', d[0x2b4:0x2d4])
print('  u32s @0x2b4..0x2d4:', [hex(x) for x in vals])
print('  u16s @0x2b4..0x2bc:', [hex(x) for x in struct.unpack('<4H', d[0x2b4:0x2bc])])
p1, p2, p3 = vals[2], vals[3], vals[4]
print(f'  p1=0x{p1:x} p2=0x{p2:x} p3=0x{p3:x} (p2-p1=0x{p2-p1:x}, p3-p2=0x{p3-p2:x})')

# --- code/load blocks (D7A82D1F)
print('\n== code/load blocks (0xD7A82D1F) ==')
for m in re.finditer(re.escape(struct.pack('<I', 0xD7A82D1F)), d):
    o = m.start()
    if o + 12 > len(d): continue
    magic, load, entry = struct.unpack('<III', d[o:o+12])
    print(f'  hdr@file 0x{o:x}: load=0x{load:08x} entry=0x{entry:08x}  code@file 0x{o+0xc:x}')

# --- hash record table
print('\n== 32-byte hash records (28-byte hash + u32 length) ==')
def scan_runs(start, end):
    # assume alignment found from longest run
    best = None
    for align in range(0x20):
        run = 0; s = None
        for o in range(start + align, end, 0x20):
            if o + 0x20 > len(d): break
            L = struct.unpack('<I', d[o+28:o+32])[0]
            if 0 < L < 0x10000:
                if run == 0: s = o
                run += 1
            else:
                if best is None or run > best[0]: best = (run, s, o)
                run = 0
        if run and (best is None or run > best[0]): best = (run, s, o+0x20)
    return best

best = scan_runs(0x5bd000, 0x5c6000)
print(f'  longest aligned run: {best[0]} records 0x{best[1]:x}..0x{best[2]:x}')
# inventory the two runs found earlier
for label, start in [('run1', 0x5bd690), ('run2', 0x5c34d0)]:
    o = start; lens = []
    while o + 0x20 <= len(d):
        L = struct.unpack('<I', d[o+28:o+32])[0]
        if not (0 < L < 0x10000): break
        lens.append(L); o += 0x20
    print(f'  {label}: start=0x{start:x} end=0x{o:x} count={len(lens)} sum_pages={sum(lens)} '
          f'sum_4KiB=0x{sum(lens)*0x1000:x}')
# zero-length record at 0x5c34b0
print(f'  record with length 0 at 0x5c34b0: len={struct.unpack("<I", d[0x5c34b0+28:0x5c34b0+32])[0]}')
# the 69-record tail table starting at p3
print(f'  header p3=0x{p3:x}: 69 records => end 0x{p3+69*32:x}')
lens69 = [struct.unpack('<I', d[p3+i*32+28:p3+i*32+32])[0] for i in range(69)]
print(f'    lens first8={lens69[:8]} last3={lens69[-3:]} sum={sum(lens69)} sum*4KiB=0x{sum(lens69)*0x1000:x}')
print(f'    next u32 @0x{p3+69*32+28:x} = 0x{struct.unpack("<I", d[p3+69*32+28:p3+69*32+32])[0]:x} (garbage => table end)')
# p2 and p1 relation to run2 record grid
for name, p in [('p1', p1), ('p2', p2), ('p3', p3)]:
    off = p - 0x5c34d0
    print(f'  {name}=0x{p:x}: rel_run2={off} mod32={off%32} record_idx={off//32}')

# --- CFP signature records
print('\n== CFP signature records (RSA/ECC) ==')
TAGS = {0xD7C82D1F: ('RSA', 0xB4), 0xC6B71C0E: ('EC256', 0xBC), 0xB5A60BFD: ('EC512', 0xBC)}
recs = []
for tag, (name, sz) in TAGS.items():
    for m in re.finditer(re.escape(struct.pack('<I', tag)), d):
        o = m.start()
        if o < 8: continue
        size = struct.unpack('<I', d[o-8:o-4])[0]
        ver = struct.unpack('<I', d[o-4:o])[0]
        if size not in (0xB4, 0xBC) or ver != 0x00010001: continue
        body = o - 4 - size
        if body < 0: continue
        b = d[body:body+size]
        nonff = sum(1 for x in b if x != 0xff)
        strs = re.findall(rb'[ -~]{5,}', b)
        recs.append((o, name, size, body, nonff, [s.decode('latin1') for s in strs[:2]]))
recs.sort()
for o, name, size, body, nonff, strs in recs:
    kind = 'SIGNED' if nonff > 30 else 'all-0xFF/unsigned'
    print(f'  tag@0x{o:07x} {name:<5} size=0x{size:x} body@0x{body:07x} nonFF={nonff:3d}/{size} '
          f'{kind:<16} strs={strs}')

# --- .osbl_2m comparison
print('\n== .osbl_2m.bin comparison ==')
if os.path.exists('.osbl_2m.bin'):
    o = open('.osbl_2m.bin', 'rb').read()
    print(f'  .osbl_2m.bin size={len(o)} sha256={hashlib.sha256(o).hexdigest()}')
    for label, blob, off in [('1098 SFI @0x14 (VA 0x40000000)', d, 0x14),
                             ('1098 SFI @0x08', d, 0x08)]:
        seg = blob[off:off+len(o)]
        eq = sum(1 for a, b in zip(seg, o) if a == b)
        print(f'  equal bytes vs {label}: {eq}/{len(o)} ({100.0*eq/len(o):.2f}%)')
    if os.path.exists('chevka_extract/chevka_payload.bin'):
        c = open('chevka_extract/chevka_payload.bin', 'rb').read()
        for off in (0x0c,):
            seg = c[off:off+len(o)]
            eq = sum(1 for a, b in zip(seg, o) if a == b)
            print(f'  equal bytes vs chevka_payload @0x{off:x} (342 VA base): {eq}/{len(o)} ({100.0*eq/len(o):.2f}%)')
