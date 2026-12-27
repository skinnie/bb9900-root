#!/usr/bin/env python3
"""Build 1098 M1 offline->runtime staging artifacts (OFFLINE, read-only on inputs).

Outputs (all under astra_out_js/claude_1098_stage/):
  staging_1098_runtime_writes.json : parameterized runtime-write table (M1 + optional M2 patch table)
  staging_1098_markers.json        : page markers for code/data pages + calibration rules
  staging_1098_fixup_checklist.json: exact cave operand sites that must be resolved on-device + donors

Runtime mapping model (derived from 342 device-verified mapping; shift calibrated per-device by markers):
  code: runtime_addr(code_off) = page_base[(code_off + S) >> 12] + ((code_off + S) & 0xfff)
  data: runtime_addr(data_off) = data_page_base[(data_off + D) >> 12] + ((data_off + D) & 0xfff)
  S default 0x190 (342-verified); D default 0x4f4 (342-verified). Both MUST be calibrated on the 1098
  device from scanned marker addresses (see markers json: S = (found_addr_low12 - marker_file_off) mod 4096).
No device touched. Nothing outside this directory is modified.
"""
import hashlib, json, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
C1098 = ROOT / 'astra_out_js' / 'claude_1098'
sys.path.insert(0, str(C1098))
import data_roundtrip_1098 as DR

STOCK = ROOT / 'crypto_orig_sibs' / 'net_rim_crypto-10.cod'
M1    = C1098 / 'crypto-10_1098_M1_patched.cod'
M2_TBL = ROOT / 'astra_out_js' / 'claude_1098_m2' / 'tls1098_m2_patch_table.json'
M2_COD = ROOT / 'astra_out_js' / 'claude_1098_m2' / 'crypto-10_1098_M1M2_patched.cod'
MANIFEST = C1098 / 'tls1098_m1_patch_table_v13_FINAL.json'
LAYOUT = C1098 / 'tls1098_layout_full.json'

CODE_START, DATA_START = 44, 53040
CODE_SIZE, DATA_SIZE = 52996, 31784
COD_SIZE = 85504
S_DEFAULT = 0x190
D_DEFAULT = 0x4F4
FIXUP_DATA_MIN = 0x6c5a   # first data fixup-table byte changed by M1 (from stock/M1 diff)
CODE_PAGES = (CODE_SIZE + S_DEFAULT + 4095) // 4096       # 14 (0..13)
DATA_PAGES = (DATA_SIZE + D_DEFAULT + 4095) // 4096       # 9  (0..8)
DATA_STATIC_END = 0x3676  # initStaticData end (json mini_header.initStaticData=13942)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def parse_all_fixups(buf):
    """Parse stock/M1 fixup tables; return dict of lists of (site_operand_off, member_info)."""
    out = {}
    for name, rel in DR.TABLES.items():
        cnt, fo, end, members = DR.parse_table(buf, rel)
        sites = []
        for mi, (ref, offs) in enumerate(members):
            for o in offs:
                sites.append((o, {'table': name, 'member': mi, 'ref': ref.hex()}))
        out[name] = {'count': cnt, 'sites': sites, 'end_rel': end - DATA_START}
    cnt, fo, end, entries = DR.parse_classcode(buf)
    sites = []
    for cref, offs in entries:
        for o in offs:
            sites.append((o, {'table': 'classCodeFixups', 'cref': hex(cref)}))
    out['classCodeFixups'] = {'count': cnt, 'sites': sites, 'end_rel': end - DATA_START}
    return out


def forbidden_code_offsets(fixups):
    """Code offsets whose runtime bytes may differ from the .cod file due to loader fixups."""
    forb = set()
    for t in ('routineFixups', 'staticRoutineFixups'):
        for o, _ in fixups[t]['sites']:
            # opcode at o-1, 4-byte operand at o..o+3 (be conservative: +-1 to +5)
            forb.update(range(o - 2, o + 5))
    for t in ('virtualRoutineFixups', 'classCodeFixups'):
        for o, _ in fixups[t]['sites']:
            # opcode at o-1, 2-byte operand at o..o+1
            forb.update(range(o - 2, o + 3))
    return forb


def fixup_sites_in(fixups, lo, hi, tables=('virtualRoutineFixups', 'classCodeFixups',
                                           'routineFixups', 'staticRoutineFixups')):
    out = []
    for t in tables:
        for o, info in fixups[t]['sites']:
            if lo <= o < hi:
                out.append((o, info))
    return out


def split_by_page(off, data, shift, kind):
    """Split a write at runtime 4KB page boundaries; return list of chunks."""
    out = []
    p = 0
    while p < len(data):
        f = off + p
        page = (f + shift) >> 12
        po = (f + shift) & 0xfff
        n = min(len(data) - p, 0x1000 - po)
        out.append({'kind': kind, 'file_off': f, 'page': page, 'page_off': po,
                    'len': n, 'bytes': data[p:p + n].hex()})
        p += n
    return out


def main():
    global S_DEFAULT, D_DEFAULT, CODE_PAGES, DATA_PAGES
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('--S', default=hex(S_DEFAULT), help='code runtime shift (hex), default 0x190')
    ap.add_argument('--D', default=hex(D_DEFAULT), help='data runtime shift (hex), default 0x4f4')
    args = ap.parse_args()
    S_DEFAULT = int(args.S, 16) & 0xfff
    D_DEFAULT = int(args.D, 16) & 0xfff
    CODE_PAGES = (CODE_SIZE + S_DEFAULT + 4095) // 4096
    DATA_PAGES = (DATA_SIZE + D_DEFAULT + 4095) // 4096
    stock = STOCK.read_bytes()
    m1 = M1.read_bytes()
    assert len(stock) == COD_SIZE and len(m1) == COD_SIZE
    manifest = json.loads(MANIFEST.read_text())
    layout = json.loads(LAYOUT.read_text())
    stock_fix = parse_all_fixups(stock)
    m1_fix = parse_all_fixups(m1)
    forb_code = forbidden_code_offsets(stock_fix)
    forb_code |= forbidden_code_offsets(m1_fix)

    # optional M2 table (built by the M2 port worker)
    m2_entries = []
    m2_source = None
    if M2_TBL.exists():
        m2 = json.loads(M2_TBL.read_text())
        m2_source = str(M2_TBL.relative_to(ROOT))
        # accept list or dict with 'patches'/'writes'
        lst = m2 if isinstance(m2, list) else (m2.get('patches') or m2.get('writes') or m2.get('entries') or [])
        for e in lst:
            off = e.get('code_off', e.get('off'))
            new = e.get('new') or e.get('bytes')
            old = e.get('old') or e.get('stock_old') or e.get('orig')
            kind = e.get('kind', 'code')
            if isinstance(off, str): off = int(off, 16)
            if isinstance(new, str): new = bytes.fromhex(new)
            if isinstance(old, str): old = bytes.fromhex(old) if old else None
            m2_entries.append({'kind': kind, 'off': off, 'old': old, 'new': new,
                               'label': e.get('label', e.get('tag', 'm2')), 'src': 'm2'})

    # ---------- build write list ----------
    writes = []
    caves = manifest['caves'] if isinstance(manifest['caves'], list) else []
    # resolve cave offsets/lengths defensively (strings or ints)
    def toint(x): return int(x, 16) if isinstance(x, str) else int(x)
    cave_objs = []
    for c in caves:
        coat = toint(c['code_off']); clen = toint(c['len'])
        cave_objs.append((c['name'], coat, clen))
    # verify against layout() from patch_image if importable? offline: distances from M1 cod diff
    fixup_operand_sites = []  # filled from manifest repoints
    for g in manifest['data_fixup_repoints_net_zero']['virtualRoutineFixups']:
        for add in g['add']:
            fixup_operand_sites.append({'site': toint(add), 'opcode_off': toint(add) - 1,
                                        'semantic': g['role'], 'table': 'virtualRoutineFixups',
                                        'placeholder': 'ffff'})
    for g in manifest['data_fixup_repoints_net_zero']['classCodeFixups']:
        fixup_operand_sites.append({'site': toint(g['to']), 'opcode_off': toint(g['to']) - 1,
                                    'semantic': 'classref ' + g['what'], 'table': 'classCodeFixups',
                                    'placeholder': 'ffff', 'from': toint(g['from'])})
    # Explicit donor map: removed stock use-sites with the same member/classref (resolved at load by stock loader)
    donors_by_site = {}
    for g in manifest['data_fixup_repoints_net_zero']['virtualRoutineFixups']:
        rem = [toint(x) for x in g['remove']]; add = [toint(x) for x in g['add']]
        for a, d in zip(add, rem):
            donors_by_site[a] = d
    for g in manifest['data_fixup_repoints_net_zero']['classCodeFixups']:
        donors_by_site[toint(g['to'])] = toint(g['from'])
    fixup_site_bytes = set()
    for fs in fixup_operand_sites:
        s = fs['site']
        fixup_site_bytes.update([s, s + 1])
        fs['manifest_from_site'] = donors_by_site.get(s)
        fs['placeholder_bytes_in_m1'] = m1[CODE_START + s:CODE_START + s + 2].hex()
        fs['opcode_byte_in_m1'] = '0x%02x' % m1[CODE_START + s - 1]
        fs['runtime_rule'] = 'copy 2 bytes from a runtime stock donor operand of the SAME member/classref'
        fs['page'] = (s + S_DEFAULT) >> 12
        fs['page_off'] = (s + S_DEFAULT) & 0xfff

    def add_write(kind, off, old, new, label, src):
        assert off >= 0 and off + len(new) <= (CODE_SIZE if kind == 'code' else DATA_SIZE), (kind, hex(off), len(new))
        if 0 < len(old) and len(old) != len(new):
            # size-neutral guaranteed; if length differs, caller supplies exact old span
            raise ValueError('len mismatch %s %s %d vs %d' % (kind, label, len(old), len(new)))
        writes.append({'kind': kind, 'off': off, 'old': old.hex(), 'new': new.hex(),
                       'label': label, 'src': src})

    # caves: new bytes from M1 cod (split around runtime-fixup operand sites)
    for name, coat, clen in cave_objs:
        new = m1[CODE_START + coat:CODE_START + coat + clen]
        old = stock[CODE_START + coat:CODE_START + coat + clen]
        # split around fixup holes
        holes = sorted(s - coat for s in fixup_site_bytes if coat <= s < coat + clen)
        cursor = 0
        seg = 0
        for h in holes:
            if h > cursor:
                add_write('code', coat + cursor, old[cursor:h], new[cursor:h],
                          '%s[%d]' % (name, seg), 'm1')
                seg += 1
            cursor = h + 1  # skip 2-byte placeholder (holes are individual bytes; merge handled below)
        # rebuild properly: merge consecutive hole bytes into ranges
        ranges = []
        for h in holes:
            if ranges and h == ranges[-1][1] + 1:
                ranges[-1] = (ranges[-1][0], h)
            else:
                ranges.append((h, h))
        writes = [w for w in writes if not (w['label'].startswith(name + '[') and w['src'] == 'm1')]
        cursor = 0
        for i, (a, b) in enumerate(ranges):
            if a > cursor:
                add_write('code', coat + cursor, old[cursor:a], new[cursor:a], '%s_seg%d' % (name, i), 'm1')
            cursor = b + 1
        if cursor < clen:
            add_write('code', coat + cursor, old[cursor:], new[cursor:], '%s_seg%d' % (name, len(ranges)), 'm1')

    # code byte patches from manifest (new bytes also from manifest; verify against M1 cod)
    for p in manifest['code_byte_patches']:
        off = toint(p['off']); old = bytes.fromhex(p['old']); new = bytes.fromhex(p['new'])
        m1b = m1[CODE_START + off:CODE_START + off + len(new)]
        assert m1b == new, ('M1 cod mismatch for %s @0x%x: %s vs %s' % (p.get('label'), off, m1b.hex(), new.hex()))
        add_write('code', off, old, new, p.get('label', 'patch'), 'm1')

    # data literal patches (skip data fixup tables - loader-only)
    for p in manifest['data_literal_patches']:
        off = toint(p['data_off']) if 'data_off' in p else toint(p['off'])
        old = bytes.fromhex(p['old']); new = bytes.fromhex(p['new'])
        m1b = m1[DATA_START + off:DATA_START + off + len(new)]
        assert m1b == new, ('M1 data mismatch @0x%x' % off)
        add_write('data', off, old, new, p.get('label', 'data'), 'm1')

    # optional M2 writes
    for e in m2_entries:
        if e['kind'] not in ('code', 'data'):
            continue
        old = e['old'] if e['old'] is not None else stock[(CODE_START if e['kind'] == 'code' else DATA_START) + e['off']:
                                                           (CODE_START if e['kind'] == 'code' else DATA_START) + e['off'] + len(e['new'])]
        add_write(e['kind'], e['off'], old, e['new'], e['label'], 'm2')

    # check no overlap among write intervals (after sorting)
    bykind = {'code': [], 'data': []}
    for w in writes:
        bykind[w['kind']].append((w['off'], w['off'] + len(w['old']) // 2, w['label']))
    for k, lst in bykind.items():
        lst.sort()
        for a, b in zip(lst, lst[1:]):
            assert a[1] <= b[0], ('overlap in %s: %s and %s' % (k, a, b))

    # -------- donor candidates for cave fixup sites (stock loader-resolved sites of SAME member/classref) --------
    cave_windows = [(0x3f71, 0x4142), (0xbe69, 0xbf0a)]
    write_ranges = {'code': [], 'data': []}
    for w in writes:
        write_ranges[w['kind']].append((w['off'] - 2, w['off'] + len(w['old']) // 2 + 2))
    def in_any(x, rngs):
        return any(a <= x < b for a, b in rngs)
    def bad_code_site(o):
        if in_any(o, write_ranges['code']): return True
        return any(a <= o < b for a, b in cave_windows)
    def stock_members(ref_table):
        out = {}
        for tname in ('routineFixups', 'staticRoutineFixups', 'virtualRoutineFixups'):
            cnt, fo, end, members = DR.parse_table(stock, DR.TABLES[tname])
            for mi, (ref, offs) in enumerate(members):
                out[(tname, mi, ref.hex())] = offs
        return out
    # M1 member/cref of each dest site
    m1_members = {}
    for tname in ('routineFixups', 'staticRoutineFixups', 'virtualRoutineFixups'):
        cnt, fo, end, members = DR.parse_table(m1, DR.TABLES[tname])
        for mi, (ref, offs) in enumerate(members):
            for o in offs:
                m1_members[o] = (tname, mi, ref.hex())
    m1_cc = {}
    cnt, fo, end, entries = DR.parse_classcode(m1)
    for cref, offs in entries:
        for o in offs:
            m1_cc[o] = cref
    stock_mem = stock_members(None)
    cnt, fo, end, scc = DR.parse_classcode(stock)
    stock_cc = {cref: offs for cref, offs in scc}
    for fs in fixup_operand_sites:
        dst = fs['site']
        cands = []
        if fs['table'] == 'virtualRoutineFixups':
            key = m1_members.get(dst)
            if key and key in stock_mem:
                cands = [o for o in stock_mem[key] if not bad_code_site(o)]
        else:
            cref = m1_cc.get(dst)
            if cref in stock_cc:
                cands = [o for o in stock_cc[cref] if not bad_code_site(o)]
        cands = sorted(set(cands))
        fs['donor_candidates'] = cands
        fs['donor_off'] = cands[0] if cands else None
        if fs['donor_off'] is not None:
            fs['donor_page'] = (fs['donor_off'] + S_DEFAULT) >> 12
            fs['donor_page_off'] = (fs['donor_off'] + S_DEFAULT) & 0xfff
            fs['donor_bytes_in_stock_placeholder'] = stock[CODE_START + fs['donor_off']:
                                                             CODE_START + fs['donor_off'] + 2].hex()

    # For each write, compute runtime chunks and page map; mark bytes whose stock value is loader-resolved
    page_map = {}
    entries = []
    for w in writes:
        shift = S_DEFAULT if w['kind'] == 'code' else D_DEFAULT
        chunks = split_by_page(w['off'], bytes.fromhex(w['new']), shift, w['kind'])
        pre = bytes.fromhex(w['old'])
        # annotate precheck note if interval includes any stock loader-fixup byte
        fs_here = []
        if w['kind'] == 'code':
            for o, info in fixup_sites_in(stock_fix, w['off'], w['off'] + len(pre)):
                fs_here.append({'site': o, 'table': info['table'], 'note': 'stock loader resolved this site'})
        for ch in chunks:
            page_map.setdefault('%s_page_%d' % (w['kind'], ch['page']),
                                {'needed_by': []})['needed_by'].append(w['label'])
        entries.append({'kind': w['kind'], 'file_off': w['off'], 'len': len(pre), 'label': w['label'],
                        'src': w['src'], 'stock_old': w['old'], 'new': w['new'],
                        'chunks': chunks,
                        'stock_fixup_sites_inside': fs_here,
                        'precheck_note': ('bytes at stock_fixup_sites_inside differ at runtime; skip precheck there'
                                          if fs_here else 'precheck stock_old against runtime bytes before write')})

    # ---------- markers ----------
    allbytes = stock
    code_bytes = stock[CODE_START:CODE_START + CODE_SIZE]
    data_bytes = stock[DATA_START:DATA_START + DATA_SIZE]

    def choose_markers(kind, pages, shift, page_ranges, avoid, marker_len=12):
        out = {}
        used_first = set()
        for pg in pages:
            lo, hi = page_ranges(pg)
            chosen = []
            # candidate scan across page; prefer mid-region
            step = 1
            cand_positions = list(range(lo, max(lo, hi - marker_len) + 1))
            # order from ~30% of page toward end then start
            if cand_positions:
                mid = len(cand_positions) * 3 // 10
                cand_positions = cand_positions[mid:] + cand_positions[:mid]
            for pos in cand_positions:
                if len(chosen) >= 3:
                    break
                seg = allbytes[(CODE_START if kind == 'code' else DATA_START) + pos:
                               (CODE_START if kind == 'code' else DATA_START) + pos + marker_len]
                if len(seg) < marker_len or 0xff in seg:
                    continue
                if any((pos + i) in avoid for i in range(marker_len)):
                    continue
                # unique across entire stock cod
                if allbytes.count(seg) != 1:
                    continue
                if seg[0] in used_first:
                    continue
                if len(chosen) == 0:
                    used_first.add(seg[0])
                    chosen.append({'rank': 'primary', 'file_off': pos, 'bytes': seg.hex(),
                                   'first_byte': '0x%02x' % seg[0],
                                   'expected_page_off': (pos + shift) & 0xfff,
                                   'expected_page': (pos + shift) >> 12})
                else:
                    used_first.add(seg[0])
                    chosen.append({'rank': 'fallback%d' % len(chosen), 'file_off': pos,
                                   'bytes': seg.hex(), 'first_byte': '0x%02x' % seg[0],
                                   'expected_page_off': (pos + shift) & 0xfff,
                                   'expected_page': (pos + shift) >> 12})
            out['%s_page_%d' % (kind, pg)] = chosen
        return out

    code_avoid = set(forb_code)
    # also avoid any M1 write offsets interior (markers can be outside writes; if inside a write, runtime differs)
    for w in writes:
        if w['kind'] == 'code':
            code_avoid.update(range(w['off'] - 12, w['off'] + len(w['old']) // 2 + 12))
    data_avoid = set(range(FIXUP_DATA_MIN, DATA_SIZE))
    for w in writes:
        if w['kind'] == 'data':
            data_avoid.update(range(w['off'] - 12, w['off'] + len(w['old']) // 2 + 12))

    def code_range(pg):
        a = max(0, pg * 0x1000 - S_DEFAULT); b = min(CODE_SIZE, (pg + 1) * 0x1000 - S_DEFAULT)
        return a, b

    def data_range(pg):
        a = max(0, pg * 0x1000 - D_DEFAULT)
        b = min(DATA_SIZE, DATA_STATIC_END, (pg + 1) * 0x1000 - D_DEFAULT)
        return a, b

    markers = {}
    markers.update(choose_markers('code', range(CODE_PAGES), S_DEFAULT, code_range, code_avoid))
    # data markers only pages that overlap initStaticData (pages 0..3 with D=0x4f4)
    data_pages = [pg for pg in range(DATA_PAGES) if data_range(pg)[0] < data_range(pg)[1]]
    markers.update(choose_markers('data', data_pages, D_DEFAULT, data_range, data_avoid))

    # calibration/verification info
    marker_doc = {
        'meta': {
            'module': 'net_rim_crypto-10', 'os': '7.1.0.1098',
            'stock_sha256': sha(stock), 'm1_sha256': sha(m1),
            'code_start': CODE_START, 'data_start': DATA_START,
            'code_size': CODE_SIZE, 'data_size': DATA_SIZE,
            'S_default': hex(S_DEFAULT), 'D_default': hex(D_DEFAULT),
            'code_pages': CODE_PAGES, 'data_pages': DATA_PAGES,
            'marker_len': 12,
            'note': 'marker bytes are 12B, 0xFF-free, unique in whole stock .cod, away from all stock loader '
                    'fixup sites and away from patch/write windows. Calibrate S/D on device: '
                    'S = ((found_addr & 0xfff) - (marker_file_off & 0xfff)) & 0xfff; verify same S for all found markers.',
            'scan_page_addr_rule': 'page_base(page) = ~0xfff & found_marker_addr (4KB aligned runtime allocation)',
            'runtime_addr_rule': 'code: page_base[(off+S)>>12] + ((off+S)&0xfff); data: data_page_base[(off+D)>>12] + ((off+D)&0xfff)',
        },
        'page_origins': {
            'code': [{'page': pg, 'file_start': max(0, pg * 0x1000 - S_DEFAULT),
                      'file_end': min(CODE_SIZE, (pg + 1) * 0x1000 - S_DEFAULT)}
                     for pg in range(CODE_PAGES)],
            'data': [{'page': pg, 'file_start': max(0, pg * 0x1000 - D_DEFAULT),
                      'file_end': min(DATA_SIZE, (pg + 1) * 0x1000 - D_DEFAULT)}
                     for pg in range(DATA_PAGES)],
            'rule': 'page k holds cod file offsets [k*0x1000 - SHIFT, (k+1)*0x1000 - SHIFT)',
        },
        'markers': markers,
    }

    # runtime writes doc
    write_doc = {
        'meta': {
            'module': 'net_rim_crypto-10', 'os': '7.1.0.1098',
            'stock_sha256': sha(stock), 'm1_sha256': sha(m1),
            'm2_source': m2_source,
            'S_default': hex(S_DEFAULT), 'D_default': hex(D_DEFAULT),
            'runtime_shift_rule': 'must be recalibrated on 1098 from scanned markers; defaults inherited from '
                                  'device-verified 342 mapping (code +0x190, data +0x4f4).',
            'write_order': '1) write all chunks after prechecking stock_old (skipping precheck bytes listed in '
                           'stock_fixup_sites_inside); 2) copy runtime donor operands into the 9 cave fixup sites '
                           '(staging_1098_fixup_checklist.json) AFTER cave writes; 3) flush D/I cache for modified pages.',
            'page_boundary_note': 'chunks split at 4KB runtime page boundaries; pages listed in page_map. '
                                  'If calibrated S differs from default, recompute pages/chunks with the same script '
                                  '(python3 staging_1098_build.py --S <hex> --D <hex>).',
        },
        'page_map': {k: sorted(set(v['needed_by'])) for k, v in sorted(page_map.items())},
        'writes': entries,
        'n_writes': len(entries),
        'n_chunks': sum(len(e['chunks']) for e in entries),
    }

    fixup_doc = {
        'meta': {
            'note': 'These 2-byte operands are loader-resolved in the stock signed module. RAM staging must '
                    'replace the placeholder 0xffff left in the M1 cave bytes with the live resolved value copied '
                    'from a stock donor use-site of the SAME member/classref (the stock loader resolved it at load).',
            'rule': 'runtime_write.site_bytes = runtime_read.donor_site_bytes (2 bytes)',
            'S_default': hex(S_DEFAULT),
        },
        'sites': fixup_operand_sites,
        'count': len(fixup_operand_sites),
    }

    # ---- 342-format scan-stub PAT table (primary markers; slots 0x100 + 8*i) ----
    pat = []
    idx = 0
    for key in sorted(markers, key=lambda k: (0 if k.startswith('code') else 1, int(k.rsplit('_', 1)[1]))):
        prim = [m for m in markers[key] if m['rank'] == 'primary']
        if not prim: continue
        m = prim[0]
        kind = 'code' if key.startswith('code') else 'data'
        pat.append({'name': key, 'kind': kind, 'slot': 0x100 + 8 * idx,
                    'marker_hex': m['bytes'], 'marker_len': markers_len if False else 12,
                    'file_off': m['file_off'], 'expected_page': m['expected_page'],
                    'expected_page_off': m['expected_page_off'],
                    'runtime_low12_rule': 'found_addr_low12 = marker_file_off + SHIFT (mod 4096)'})
        idx += 1
    pat_doc = {
        'meta': {
            'format': '342 scan stub PAT entry: [name, out_slot_byte_offset, [marker bytes]]; '
                      'stub scans 0x40000000..0x48000000 byte-wise, dispatches on first byte, compares rest, '
                      'stores found marker address (word) into OUT slot (slot/4).',
            'count': len(pat),
            'slots_out_base': 0x100,
            'slots_out_need_bytes': 8 * len(pat),
            'calibration': 'after stub returns found addresses: S = ((found_addr & 0xfff) - (file_off & 0xfff)) & 0xfff '
                           'must be identical for all code markers; D likewise for data markers. Then page_base[page] '
                           '= found_addr & ~0xfff for each marker page; verify page == (file_off+SHIFT)>>12.',
        },
        'pat': pat,
    }
    (HERE / 'staging_1098_scan_pat.json').write_text(json.dumps(pat_doc, indent=1))

    (HERE / 'staging_1098_runtime_writes.json').write_text(json.dumps(write_doc, indent=1))
    (HERE / 'staging_1098_markers.json').write_text(json.dumps(marker_doc, indent=1))
    (HERE / 'staging_1098_fixup_checklist.json').write_text(json.dumps(fixup_doc, indent=1))

    print('writes:', len(entries), 'chunks:', write_doc['n_chunks'], 'pages:', sorted(write_doc['page_map']))
    print('code pages needed:', sorted({c['page'] for e in entries for c in e['chunks'] if e['kind'] == 'code'}))
    print('data pages needed:', sorted({c['page'] for e in entries for c in e['chunks'] if e['kind'] == 'data'}))
    print('fixup sites:', len(fixup_operand_sites), 'donors missing:', [f for f in fixup_operand_sites if f['donor_off'] is None])
    print('markers chosen:', {k: len(v) for k, v in markers.items()})
    print('markers missing:', [k for k, v in markers.items() if not v])


if __name__ == '__main__':
    main()
