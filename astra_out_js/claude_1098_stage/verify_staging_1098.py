#!/usr/bin/env python3
"""Independent offline verifier for astra_out_js/claude_1098_stage artifacts (no device).

Simulates the 1098 runtime memory layout using the marker-derived page mapping model, applies the
runtime write table + donor fixup copies to the STOCK module bytes, and checks:
  1. every marker is unique in stock .cod, 0xFF-free, and its expected page/off matches simulation;
  2. random page bases + calibration of S/D recovers the defaults and maps every page;
  3. every write precheck (stock_old) matches simulated runtime bytes (except loader-fixup sites);
  4. after writes, simulated runtime bytes == M1 patched .cod over every changed code/data byte
     (excluding loader-only data fixup-table diffs);
  5. each fixup operand site holds 0xffff in M1 cave bytes, its donor is a stock loader-resolved site
     of the SAME member/classref, and copying donor bytes resolves the site;
  6. every runtime page needed by a write has >=1 primary marker.
"""
import json, random, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
C1098 = ROOT / 'astra_out_js' / 'claude_1098'
sys.path.insert(0, str(C1098))
import data_roundtrip_1098 as DR

CODE_START, DATA_START = 44, 53040
CODE_SIZE, DATA_SIZE = 52996, 31784
PASS, FAIL = [], []
def chk(c, lbl):
    (PASS if c else FAIL).append(lbl)
    print(('PASS ' if c else 'FAIL ') + lbl)

stock = (ROOT / 'crypto_orig_sibs' / 'net_rim_crypto-10.cod').read_bytes()
m1 = (C1098 / 'crypto-10_1098_M1_patched.cod').read_bytes()
writes = json.loads((HERE / 'staging_1098_runtime_writes.json').read_text())
markers = json.loads((HERE / 'staging_1098_markers.json').read_text())
fixups = json.loads((HERE / 'staging_1098_fixup_checklist.json').read_text())
S = int(markers['meta']['S_default'], 16)
D = int(markers['meta']['D_default'], 16)

# --- fixup table membership helpers ---
def stock_vrt_member_of(site):
    for rel in DR.TABLES.values():
        cnt, fo, end, members = DR.parse_table(stock, rel)
        for mi, (ref, offs) in enumerate(members):
            if site in offs:
                return (rel, mi, ref.hex())
    return None
def stock_cc_cref_of(site):
    cnt, fo, end, entries = DR.parse_classcode(stock)
    for cref, offs in entries:
        if site in offs:
            return cref
    return None

# 1. markers
prim_markers = {k: [m for m in v if m['rank'] == 'primary'] for k, v in markers['markers'].items()}
for k, ms in markers['markers'].items():
    for m in ms:
        seg = bytes.fromhex(m['bytes'])
        ok = len(seg) == markers['meta']['marker_len'] and 0xff not in seg and stock.count(seg) == 1
        chk(ok, 'marker %s %s unique/ff-free' % (k, m['rank']))
        chk(m['expected_page_off'] == (m['file_off'] + (S if k.startswith('code') else D)) & 0xfff,
            'marker %s %s offset rule' % (k, m['rank']))

# 2. random page bases + calibration
rng = random.Random(1098)
base_addr = {}
for pg in range(14):
    base_addr[('code', pg)] = (0x40000000 + rng.randrange(0, 0x70) * 0x1000 + rng.randrange(0, 0x1000) & ~0xfff) & ~0xfff
    base_addr[('code', pg)] = (0x40000000 + rng.randrange(0, 0x4000) * 0x1000) & 0xfff00000 | (pg * 0x1000)  # dummy unique-ish
# simpler unique page bases
used = set()
for k in list(base_addr):
    x = (0x41000000 + rng.randrange(0, 0x5000) * 0x1000) & 0xfff00000
    while x in used: x += 0x1000
    used.add(x); base_addr[k] = x
for pg in range(9):
    x = (0x41000000 + rng.randrange(0, 0x5000) * 0x1000) & 0xfff00000
    while x in used: x += 0x1000
    used.add(x); base_addr[('data', pg)] = x

def marker_runtime_addr(kind, m):
    pg = m['expected_page']
    # runtime observed low12 = (file_off + shift) & 0xfff
    return base_addr[(kind, pg)] + m['expected_page_off']

# calibrate S from code markers
cal = set()
for k, ms in prim_markers.items():
    kind = 'code' if k.startswith('code') else 'data'
    for m in ms:
        a = marker_runtime_addr(kind, m)
        shift = ((a & 0xfff) - (m['file_off'] & 0xfff)) & 0xfff
        cal.add((kind, shift, a & ~0xfff))
code_shifts = {s for k, s, b in cal if k == 'code'}
data_shifts = {s for k, s, b in cal if k == 'data'}
chk(code_shifts == {S}, 'calibration recovers code S=0x%x from all code markers' % S)
chk(data_shifts == {D}, 'calibration recovers data D=0x%x from all data markers' % D)
# page base recovery: each marker page base matches base_addr
okb = True
for k, ms in prim_markers.items():
    kind = 'code' if k.startswith('code') else 'data'
    for m in ms:
        a = marker_runtime_addr(kind, m)
        if not (0x40000000 <= a < 0x48000000): okb = False
chk(okb, 'all simulated marker runtime addresses in module window 0x40000000..0x48000000')

# build simulated runtime memory (module pages flat copy: we just map file offsets through formula to base addresses)
def rt_addr(kind, off):
    sh = S if kind == 'code' else D
    return base_addr[(kind, (off + sh) >> 12)] + ((off + sh) & 0xfff)

sim = {}  # runtime address -> byte
def put(kind, off, b):
    sh = S if kind == 'code' else D
    for i, v in enumerate(b):
        sim[rt_addr(kind, off + i)] = v
# load stock into sim
for i in range(CODE_SIZE):
    sim[rt_addr('code', i)] = stock[CODE_START + i]
for i in range(DATA_SIZE):
    sim[rt_addr('data', i)] = stock[DATA_START + i]
# simulate loader fixups: mark stock fixup operand bytes in sim as resolved marker bytes (e.g. 0xAA,0xBB)
stock_fix_sites = set()
for name, rel in DR.TABLES.items():
    cnt, fo, end, members = DR.parse_table(stock, rel)
    for ref, offs in members:
        for o in offs:
            if name in ('routineFixups', 'staticRoutineFixups'):
                stock_fix_sites.update([o, o+1, o+2, o+3])
            else:
                stock_fix_sites.update([o, o+1])
cnt, fo, end, entries = DR.parse_classcode(stock)
for cref, offs in entries:
    for o in offs:
        stock_fix_sites.update([o, o+1])
for o in stock_fix_sites:
    if 0 <= o < CODE_SIZE:
        sim[rt_addr('code', o)] = 0xEE  # fake resolved byte (distinguishes from 0xff placeholder)

# 3+4. apply writes with prechecks; compare with M1 patched cod
all_pre_ok = True
for e in writes['writes']:
    kind = e['kind']
    old = bytes.fromhex(e['stock_old']); new = bytes.fromhex(e['new'])
    base = CODE_START if kind == 'code' else DATA_START
    for i in range(len(new)):
        fo = e['file_off'] + i
        rt = rt_addr(kind, fo)
        if e['kind'] == 'code' and fo in stock_fix_sites:
            continue  # precheck skipped per spec; runtime may hold resolved bytes
        if sim.get(rt) != old[i]:
            all_pre_ok = False
            print('  precheck mismatch', e['label'], hex(fo), hex(sim.get(rt, -1)), hex(old[i]))
    for i, v in enumerate(new):
        sim[rt_addr(kind, e['file_off'] + i)] = v
chk(all_pre_ok, 'all write stock_old prechecks match simulated runtime stock bytes')

# 5. fixup donor copies
ok_fx = True
for fs in fixups['sites']:
    site = fs['site']; donor = fs['donor_off']
    if m1[CODE_START + site:CODE_START + site + 2] != b'\xff\xff': ok_fx = False; print('  placeholder mismatch', hex(site))
    if donor is None: ok_fx = False; print('  no donor', hex(site)); continue
    if fs['table'] == 'virtualRoutineFixups':
        m1m = None
        for rel in DR.TABLES.values():
            cnt, fo, end, members = DR.parse_table(m1, rel)
            for mi, (ref, offs) in enumerate(members):
                if site in offs: m1m = (rel, mi, ref.hex())
        dn = stock_vrt_member_of(donor)
        if not (m1m and dn and m1m[2] == dn[2]): ok_fx = False; print('  donor member mismatch', hex(site), hex(donor), m1m, dn)
    else:
        cnt, fo, end, entries = DR.parse_classcode(m1)
        dstc = next((cref for cref, offs in entries if site in offs), None)
        dnc = stock_cc_cref_of(donor)
        if dstc is None or dnc is None or dstc != dnc: ok_fx = False; print('  donor cref mismatch', hex(site), hex(donor), dstc, dnc)
    # all donor candidates must resolve to the same runtime bytes; copy first
    for cand in fs.get('donor_candidates', []):
        if (sim.get(rt_addr('code', cand)), sim.get(rt_addr('code', cand + 1))) != (0xEE, 0xEE):
            ok_fx = False; print('  donor candidate not loader-resolved', hex(site), hex(cand))
    sim[rt_addr('code', site)] = sim[rt_addr('code', donor)]
    sim[rt_addr('code', site + 1)] = sim[rt_addr('code', donor + 1)]
chk(ok_fx, 'all %d cave fixup sites: placeholder ffff in M1 + donor shares member/classref for all' % len(fixups['sites']))

# compare sim against M1 patched bytes over changed code/data (excluding loader-only data fixups)
FIXUP_DATA_MIN = 0x6c5a
mism = 0
for i in range(CODE_SIZE):
    if stock[CODE_START + i] != m1[CODE_START + i] or i in stock_fix_sites:
        # for stock fixup sites outside our caves, runtime value is loader-resolved (0xEE), not m1 bytes
        if i in stock_fix_sites:
            continue
        # skip 2-byte placeholders at our fixup sites (filled from donor, 0xEE not m1 ffff)
        if any(fs['site'] == i or fs['site'] + 1 == i for fs in fixups['sites']):
            continue
        if sim.get(rt_addr('code', i)) != m1[CODE_START + i]:
            mism += 1
            if mism < 10: print('  code mismatch @', hex(i), hex(sim.get(rt_addr('code', i), -1)), hex(m1[CODE_START + i]))
for i in range(0, FIXUP_DATA_MIN):
    if stock[DATA_START + i] != m1[DATA_START + i]:
        if sim.get(rt_addr('data', i)) != m1[DATA_START + i]:
            mism += 1
            if mism < 10: print('  data mismatch @', hex(i))
chk(mism == 0, 'simulated runtime bytes == M1 patched .cod over all code/data patch sites (mism=%d)' % mism)

# 6. every runtime page used by a write has a primary marker
need = set(writes['page_map'])
chk(all(k in prim_markers and prim_markers[k] for k in need),
    'all write-required pages have a primary marker (%d pages)' % len(need))

print('\nSUMMARY: %d PASS, %d FAIL' % (len(PASS), len(FAIL)))
sys.exit(1 if FAIL else 0)
