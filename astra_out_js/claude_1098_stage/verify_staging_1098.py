#!/usr/bin/env python3
"""Independent offline verifier for astra_out_js/claude_1098_stage artifacts (no device).

usage: verify_staging_1098.py [--suffix <prefix>]
Defaults: target recorded in runtime_writes.json (M1M2 combined if present).
Checks markers/calibration, prechecks (with stock loader-fixup exceptions), runtime writes,
donor fixup holes (same member/classref, widths 2/4), and final-state byte equality.
"""
import argparse, json, random, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
C1098 = ROOT / 'astra_out_js' / 'claude_1098'
sys.path.insert(0, str(C1098))
import data_roundtrip_1098 as DR

CODE_START, DATA_START = 44, 53040
CODE_SIZE, DATA_SIZE = 52996, 31784
FIXUP_DATA_MIN = 24150
PASS, FAIL = [], []
def chk(c, lbl):
    (PASS if c else FAIL).append(lbl)
    print(('PASS ' if c else 'FAIL ') + lbl)

ap = argparse.ArgumentParser(); ap.add_argument('--suffix', default=''); args = ap.parse_args()
suf = args.suffix
writes = json.loads((HERE / ('staging_1098_%sruntime_writes.json' % suf)).read_text())
markers = json.loads((HERE / ('staging_1098_%smarkers.json' % suf)).read_text())
fixups = json.loads((HERE / ('staging_1098_%sfixup_checklist.json' % suf)).read_text())
pat = json.loads((HERE / ('staging_1098_%sscan_pat.json' % suf)).read_text())
stock = (ROOT / 'crypto_orig_sibs' / 'net_rim_crypto-10.cod').read_bytes()
final = (ROOT / writes['meta']['final_cod']).read_bytes()
m1 = (C1098 / 'crypto-10_1098_M1_patched.cod').read_bytes()
S = int(markers['meta']['S_default'], 16); D = int(markers['meta']['D_default'], 16)
WIDTH = {'routineFixups': 4, 'staticRoutineFixups': 4, 'virtualRoutineFixups': 2, 'classCodeFixups': 2}

def parse_fixups(buf):
    out = []
    for name, rel in DR.TABLES.items():
        cnt, fo, end, members = DR.parse_table(buf, rel)
        for mi, (ref, offs) in enumerate(members):
            for o in offs:
                out.append({'table': name, 'site': o, 'width': WIDTH[name], 'member': mi, 'ref': ref.hex()})
    cnt, fo, end, entries = DR.parse_classcode(buf)
    for cref, offs in entries:
        for o in offs:
            out.append({'table': 'classCodeFixups', 'site': o, 'width': 2, 'cref': cref})
    return out
stock_fx = parse_fixups(stock); final_fx = parse_fixups(final)
stock_items = {it['site']: it for it in stock_fx}
final_items = {it['site']: it for it in final_fx}

# 1. markers
prim_markers = {k: [m for m in v if m['rank'] == 'primary'] for k, v in markers['markers'].items()}
for k, ms in markers['markers'].items():
    for m in ms:
        seg = bytes.fromhex(m['bytes'])
        chk(len(seg) == 12 and 0xff not in seg and stock.count(seg) == 1, 'marker %s %s unique/ff-free' % (k, m['rank']))
        sh = S if k.startswith('code') else D
        chk(m['expected_page_off'] == (m['file_off'] + sh) & 0xfff, 'marker %s %s offset rule' % (k, m['rank']))

# 2. random page bases + calibration
rng = random.Random(1098)
base_addr = {}; used = set()
for kind, npages in (('code', 14), ('data', 9)):
    for pg in range(npages):
        x = (0x41000000 + rng.randrange(0, 0x5000) * 0x1000) & 0xfff00000
        while x in used: x += 0x1000
        used.add(x); base_addr[(kind, pg)] = x
cal_s = set(); cal_d = set()
for k, ms in prim_markers.items():
    kind = 'code' if k.startswith('code') else 'data'
    for m in ms:
        pg = m['expected_page']
        a = base_addr[(kind, pg)] + m['expected_page_off']
        sh = ((a & 0xfff) - (m['file_off'] & 0xfff)) & 0xfff
        (cal_s if kind == 'code' else cal_d).add(sh)
chk(cal_s == {S}, 'calibration recovers code S=0x%x' % S)
chk(cal_d == {D}, 'calibration recovers data D=0x%x' % D)

def rt_addr(kind, off):
    sh = S if kind == 'code' else D
    return base_addr[(kind, (off + sh) >> 12)] + ((off + sh) & 0xfff)

sim = {}
for i in range(CODE_SIZE): sim[rt_addr('code', i)] = stock[CODE_START + i]
for i in range(DATA_SIZE): sim[rt_addr('data', i)] = stock[DATA_START + i]
stock_resolved = set()
for it in stock_fx:
    for i in range(it['width']):
        o = it['site'] + i
        if 0 <= o < CODE_SIZE:
            sim[rt_addr('code', o)] = 0xEE; stock_resolved.add(o)

# 2b. donor runtime-resolved check BEFORE any writes (plan reads donors first)
donor_pre_ok = True
for h in fixups['sites']:
    w = h['width']
    for c in h['donor_candidates']:
        for i in range(w):
            if sim.get(rt_addr('code', c + i)) != 0xEE:
                donor_pre_ok = False; print('  donor runtime not resolved (pre-write)', hex(h['site']), hex(c))
chk(donor_pre_ok, 'all donor candidate bytes are stock loader-resolved before writes')

# 3. prechecks + writes
pre_ok = True
for e in writes['writes']:
    kind = e['kind']; old = bytes.fromhex(e['stock_old']); new = bytes.fromhex(e['new'])
    skip = set()
    for fi in e['stock_fixup_sites_inside']:
        o = fi['site'] - e['file_off']
        skip.update(range(o, o + fi['width']))
    for i in range(len(new)):
        fo = e['file_off'] + i
        if (kind == 'code' and fo in stock_resolved) or i in skip:
            continue
        rt = rt_addr(kind, fo)
        if sim.get(rt) != old[i]:
            pre_ok = False
            if pre_ok is False and len([x for x in FAIL if 'precheck' in x]) == 0:
                print('  first precheck mismatch', e['label'], hex(fo), hex(sim.get(rt, -1)), hex(old[i]))
    for i, v in enumerate(new):
        sim[rt_addr(kind, e['file_off'] + i)] = v
chk(pre_ok, 'all write stock_old prechecks match simulated runtime stock bytes (exceptions skipped)')

# 4. donor fixup holes
holes = fixups['sites']
print('holes:', len(holes), 'target:', writes['meta']['target'])
ok_holes = True
for h in holes:
    s = h['site']; w = h['width']
    it = final_items.get(s)
    if it is None or it['width'] != w: ok_holes = False; print('  hole not in final table', hex(s)); continue
    if final[CODE_START + s:CODE_START + s + w] != b'\xff' * w: ok_holes = False; print('  final placeholder mismatch', hex(s))
    if 'ref' in it: key = ('ref', it['table'], it['ref'])
    else: key = ('cref', it['cref'])
    for c in h['donor_candidates']:
        sit = stock_items.get(c)
        if sit is None: ok_holes = False; print('  donor not a stock fixup site', hex(s), hex(c)); continue
        ckey = ('ref', sit['table'], sit['ref']) if 'ref' in sit else ('cref', sit['cref'])
        if ckey != key: ok_holes = False; print('  donor member mismatch', hex(s), hex(c))
        if sit['width'] != w: ok_holes = False; print('  donor width mismatch', hex(s), hex(c))
        if stock[CODE_START + c:CODE_START + c + w] != b'\xff' * w: ok_holes = False; print('  donor stock not placeholder', hex(c))
        if not donor_pre_ok: ok_holes = False
    if not h['donor_candidates']: ok_holes = False; print('  no donors', hex(s)); continue
    d = h['donor_candidates'][0]
    for i in range(w):
        sim[rt_addr('code', s + i)] = sim[rt_addr('code', d + i)]
    if h['donor_off'] != d: ok_holes = False; print('  donor_off mismatch', hex(s))
chk(ok_holes, 'all %d fixup holes: final placeholder ff*width, donor shares member/classref+width, donor resolved at load' % len(holes))

# 5. final-state equality
hole_bytes = set()
for h in holes: hole_bytes.update(range(h['site'], h['site'] + h['width']))
mism = 0
for i in range(CODE_SIZE):
    if i in hole_bytes or (i in stock_resolved and stock[CODE_START + i] == final[CODE_START + i]): continue
    if sim.get(rt_addr('code', i)) != final[CODE_START + i]:
        mism += 1
        if mism < 8: print('  code mismatch @', hex(i), hex(sim.get(rt_addr('code', i), -1)), hex(final[CODE_START + i]))
for i in range(FIXUP_DATA_MIN):
    if sim.get(rt_addr('data', i)) != final[DATA_START + i]:
        mism += 1
        if mism < 8: print('  data mismatch @', hex(i), hex(sim.get(rt_addr('data', i), -1)), hex(final[DATA_START + i]))
chk(mism == 0, 'simulated runtime bytes == final cod over all code/data patch sites (excluding holes/loader-only data tables) mism=%d' % mism)

# 6. markers present for pages needed + PAT first bytes distinct
need = set(writes['page_map'])
chk(all(k in prim_markers and prim_markers[k] for k in need), 'all write-required pages have primary markers (%d)' % len(need))
fb = [bytes.fromhex(e['marker_hex'])[0] for e in pat['pat']]
chk(len(set(fb)) == len(fb), 'PAT primary marker first bytes distinct (%d)' % len(fb))
print('\nSUMMARY target=%s: %d PASS, %d FAIL' % (writes['meta']['target'], len(PASS), len(FAIL)))
sys.exit(1 if FAIL else 0)
