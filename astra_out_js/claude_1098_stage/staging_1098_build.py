#!/usr/bin/env python3
"""Build 1098 staging artifacts from stock + final (M1 or M1+M2) .cod (OFFLINE, read-only inputs).

Default target: M1+M2 if astra_out_js/claude_1098_m2/crypto-10_1098_M1M2_patched.cod exists, else M1.
Outputs (written with suffix '' for target, or --suffix for alternate runs):
  staging_1098_<suffix>runtime_writes.json  : final-state runtime writes (code+data literals), page chunks,
                                             precheck old bytes, stock loader-fixup exceptions
  staging_1098_<suffix>fixup_checklist.json : runtime fixup placeholder holes (final cod ffff sites in
                                             modified ranges) + stock donor candidates (same member/classref)
  staging_1098_<suffix>markers.json         : page markers + origins (from stock cod; independent of target)
  staging_1098_<suffix>scan_pat.json        : 342-format scan PAT table
Runtime mapping: code page k holds code offsets [k*0x1000 - S, (k+1)*0x1000 - S); data analog with D.
S default 0x190, D default 0x4f4 (342-verified); calibrate on device via marker low12.
"""
import argparse, hashlib, json, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
C1098 = ROOT / 'astra_out_js' / 'claude_1098'
M2DIR = ROOT / 'astra_out_js' / 'claude_1098_m2'
sys.path.insert(0, str(C1098))
import data_roundtrip_1098 as DR

STOCK = ROOT / 'crypto_orig_sibs' / 'net_rim_crypto-10.cod'
M1 = C1098 / 'crypto-10_1098_M1_patched.cod'
M1M2 = M2DIR / 'crypto-10_1098_M1M2_patched.cod'
M2_TBL = M2DIR / 'tls1098_m2_patch_table.json'
MANIFEST = C1098 / 'tls1098_m1_patch_table_v13_FINAL.json'

CODE_START, DATA_START = 44, 53040
CODE_SIZE, DATA_SIZE = 52996, 31784
COD_SIZE = 85504
FIXUP_DATA_MIN = 24150  # 0x5e56 = routineFixups start; data fixup tables [24150,31176) are loader-only
DATA_STATIC_END = 0x3676
TABLE_WIDTH = {'routineFixups': 4, 'staticRoutineFixups': 4,
               'virtualRoutineFixups': 2, 'classCodeFixups': 2}


def sha(b): return hashlib.sha256(b).hexdigest()


def parse_fixups(buf):
    """Return dict table -> {items:[{site,width,ref}], by_site:{site:info}}; ref=ref bytes hex or cref."""
    out = {}
    for name, rel in DR.TABLES.items():
        cnt, fo, end, members = DR.parse_table(buf, rel)
        items = []
        for mi, (ref, offs) in enumerate(members):
            for o in offs:
                items.append({'table': name, 'site': o, 'width': TABLE_WIDTH[name],
                              'member': mi, 'ref': ref.hex()})
        out[name] = {'count': cnt, 'items': items, 'end_rel': end - DATA_START}
    cnt, fo, end, entries = DR.parse_classcode(buf)
    items = []
    for cref, offs in entries:
        for o in offs:
            items.append({'table': 'classCodeFixups', 'site': o, 'width': 2,
                          'cref': cref})
    out['classCodeFixups'] = {'count': cnt, 'items': items, 'end_rel': end - DATA_START}
    return out


def all_items(fx):
    for t in fx:
        for it in fx[t]['items']:
            yield it


def code_loader_resolved_bytes(fx):
    """Return dict offset -> width for bytes the stock loader resolves (operand bytes only)."""
    out = {}
    for it in all_items(fx):
        for i in range(it['width']):
            out[it['site'] + i] = True
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--target', choices=['m1', 'm1m2'], default=None)
    ap.add_argument('--S', default='0x190')
    ap.add_argument('--D', default='0x4f4')
    ap.add_argument('--suffix', default='')
    args = ap.parse_args()
    S = int(args.S, 16) & 0xfff
    D = int(args.D, 16) & 0xfff
    target = args.target or ('m1m2' if M1M2.exists() else 'm1')
    final_path = M1M2 if target == 'm1m2' else M1
    suffix = args.suffix
    stock = STOCK.read_bytes(); m1 = M1.read_bytes(); final = final_path.read_bytes()
    assert len(stock) == COD_SIZE and len(final) == COD_SIZE
    manifest = json.loads(MANIFEST.read_text())
    m2tbl = json.loads(M2_TBL.read_text()) if (target == 'm1m2' and M2_TBL.exists()) else None
    stock_fx = parse_fixups(stock); final_fx = parse_fixups(final); m1_fx = parse_fixups(m1)

    # ---------- diff stock vs final ----------
    def diff_runs(kind, limit, gap=0):
        base = CODE_START if kind == 'code' else DATA_START
        runs = []
        i = 0
        while i < limit:
            if stock[base + i] != final[base + i]:
                j = i
                while j < limit and stock[base + j] != final[base + j]:
                    j += 1
                if runs and i - runs[-1][1] <= gap:
                    runs[-1] = (runs[-1][0], j)
                else:
                    runs.append((i, j))
                i = j
            else:
                i += 1
        return runs

    code_runs = diff_runs('code', CODE_SIZE, gap=16)
    data_runs = diff_runs('data', FIXUP_DATA_MIN, gap=16)

    # ---------- find placeholder holes inside changed code ranges ----------
    def in_ranges(x, lo, hi, runs): return any(a <= x < b for a, b in runs)
    def toint0(x): return int(x, 16) if isinstance(x, str) else int(x)
    known_holes = {}  # site -> (width, role)
    for g in manifest['data_fixup_repoints_net_zero']['virtualRoutineFixups']:
        for add in g['add']:
            known_holes[toint0(add)] = (2, 'M1 virtual ' + g['role'])
    for g in manifest['data_fixup_repoints_net_zero']['classCodeFixups']:
        known_holes[toint0(g['to'])] = (2, 'M1 classref ' + g['what'])
    if m2tbl:
        roles = [('staticRoutineFixups_member7_arraycopy', 4, 'M2 static System.arraycopy'),
                 ('virtualRoutineFixups_member105_write', 2, 'M2 virtual write'),
                 ('virtualRoutineFixups_member92_read', 2, 'M2 virtual read')]
        for k, w, role in roles:
            for site in m2tbl.get('new_fixup_sites', {}).get(k, []):
                known_holes[toint0(site)] = (w, role)
    hole_items = []
    final_site_map = {it['site']: it for it in all_items(final_fx)}
    for site, (w, role) in sorted(known_holes.items()):
        it = final_site_map.get(site)
        if it is None:
            raise SystemExit('known hole 0x%x missing from final fixup table' % site)
        if it['width'] != w:
            raise SystemExit('hole 0x%x width mismatch %d vs %d' % (site, it['width'], w))
        seg = final[CODE_START + site:CODE_START + site + w]
        if seg != b'\xff' * w:
            raise SystemExit('known hole 0x%x final bytes not placeholder: %s' % (site, seg.hex()))
        if not in_ranges(site, 0, CODE_SIZE, code_runs):
            raise SystemExit('known hole 0x%x not inside a changed code run' % site)
        hole_items.append(it)
    hole_items.sort(key=lambda x: x['site'])
    known_hole_roles = {s: role for s, (w, role) in known_holes.items()}
    hole_bytes = set()
    for it in hole_items:
        hole_bytes.update(range(it['site'], it['site'] + it['width']))

    # ---------- label helper ----------
    dl = []; dlab = []
    for p in manifest.get('code_byte_patches', []):
        off = int(p['off'], 16); dl.append((off, off + len(bytes.fromhex(p['new'])), p.get('label', 'm1')))
    def toint(x): return int(x, 16) if isinstance(x, str) else int(x)
    for c in (manifest['caves'] if isinstance(manifest['caves'], list) else []):
        o = toint(c['code_off']); l = toint(c['len']); dl.append((o, o + l, c['name']))
    if m2tbl:
        for p in m2tbl.get('patches', []):
            if p.get('space', 'code') == 'code':
                o = p.get('code_off', p.get('off') - CODE_START)
                dl.append((o, o + len(bytes.fromhex(p['new'])), p.get('label', 'm2')))
    for p in manifest.get('data_literal_patches', []):
        o = toint(p.get('data_off', p.get('off', '0')))
        dlab.append((o, o + len(bytes.fromhex(p['new'])), p.get('label', 'data')))
    def label_for(kind, off, end):
        if kind == 'data':
            for a, b, l in dlab:
                if a <= off and end <= b + 64: return l
            return 'data@0x%x' % off
        best = None
        for a, b, l in dl:
            if a <= off < b or a < end <= b:
                if best is None or off - a < off - best[0]: best = (a, l)
        return best[1] if best else 'code@0x%x' % off

    # ---------- build write runs split around holes ----------
    writes = []
    def add_write(kind, off, length, label):
        base = CODE_START if kind == 'code' else DATA_START
        old = stock[base + off:base + off + length]
        new = final[base + off:base + off + length]
        writes.append({'kind': kind, 'off': off, 'len': length, 'old': old.hex(), 'new': new.hex(),
                       'label': label})
    for a, b in code_runs:
        cur = a
        p = a
        while p < b:
            if p in hole_bytes:
                if p > cur: add_write('code', cur, p - cur, label_for('code', cur, p))
                while p < b and p in hole_bytes: p += 1
                cur = p
            else:
                p += 1
        if cur < b: add_write('code', cur, b - cur, label_for('code', cur, b))
    for a, b in data_runs:
        add_write('data', a, b - a, label_for('data', a, b))

    # ---------- stock loader-resolved exceptions inside writes ----------
    stock_resolved = code_loader_resolved_bytes(stock_fx)
    stock_items = list(all_items(stock_fx))
    def exceptions_for(kind, off, length):
        if kind != 'code': return []
        out = []
        seen = set()
        for it in stock_items:
            s = it['site']; w = it['width']
            if off <= s < off + length or off <= s - 1 < off + length:
                key = (it['table'], s)
                if key in seen: continue
                seen.add(key)
                out.append({'site': s, 'width': w, 'table': it['table'],
                            'in_write_rel': s - off})
        out.sort(key=lambda x: x['site'])
        return out

    # ---------- donors for holes (same member/classref in STOCK tables) ----------
    # Donors are read from the stock runtime module BEFORE any RAM writes, so any stock use-site of the
    # same member/classref is valid (including sites inside ranges we will later overwrite).
    def bad_site(o): return False
    stock_by_key = {}
    for it in stock_items:
        key = ('ref', it['table'], it['ref']) if 'ref' in it else ('cref', it['cref'])
        stock_by_key.setdefault(key, set()).add(it['site'])
    # M2 role map
    m2_roles = {}
    if m2tbl:
        for k, sites in m2tbl.get('new_fixup_sites', {}).items():
            for s in sites:
                m2_roles[int(s, 16) if isinstance(s, str) else int(s)] = k
    # M1 role map from manifest repoints
    m1_roles = {}
    for g in manifest['data_fixup_repoints_net_zero']['virtualRoutineFixups']:
        for add in g['add']: m1_roles[toint(add)] = 'virtual ' + g['role']
    for g in manifest['data_fixup_repoints_net_zero']['classCodeFixups']:
        m1_roles[toint(g['to'])] = 'classref ' + g['what']
    holes = []
    for it in hole_items:
        s = it['site']; w = it['width']
        if 'ref' in it:
            key = ('ref', it['table'], it['ref'])
        else:
            key = ('cref', it['cref'])
        cands = sorted(o for o in stock_by_key.get(key, ()) if not bad_site(o))
        # verify stock placeholder bytes at donor site
        cands = [o for o in cands if stock[CODE_START + o:CODE_START + o + w] == b'\xff' * w]
        role = known_hole_roles.get(s) or m1_roles.get(s) or m2_roles.get(s) or ('%s member %s' % (it['table'], it.get('member', it.get('cref'))))
        holes.append({
            'site': s, 'width': w, 'table': it['table'], 'role': role,
            'final_placeholder_bytes': ('ff' * w),
            'opcode_byte_in_final': '0x%02x' % final[CODE_START + s - 1],
            'ref_or_cref': it.get('ref', it.get('cref')),
            'page': (s + S) >> 12, 'page_off': (s + S) & 0xfff,
            'donor_candidates': cands[:8],
            'donor_off': cands[0] if cands else None,
        })

    # ---------- write records with chunks/pages ----------
    def split_by_page(off, data, shift):
        out = []
        p = 0
        while p < len(data):
            f = off + p
            page = (f + shift) >> 12
            po = (f + shift) & 0xfff
            n = min(len(data) - p, 0x1000 - po)
            out.append({'file_off': f, 'page': page, 'page_off': po, 'len': n, 'bytes': data[p:p + n].hex()})
            p += n
        return out
    page_map = {}
    entries = []
    for w in writes:
        shift = S if w['kind'] == 'code' else D
        new = bytes.fromhex(w['new'])
        chunks = split_by_page(w['off'], new, shift)
        exc = exceptions_for(w['kind'], w['off'], w['len'])
        for ch in chunks:
            page_map.setdefault('%s_page_%d' % (w['kind'], ch['page']), {'needed_by': []})['needed_by'].append(w['label'])
        entries.append({
            'kind': w['kind'], 'file_off': w['off'], 'len': w['len'], 'label': w['label'],
            'stock_old': w['old'], 'new': w['new'], 'chunks': chunks,
            'stock_fixup_sites_inside': exc,
            'precheck_note': ('skip precheck bytes at stock_fixup_sites_inside (size=width)' if exc
                              else 'precheck stock_old against runtime bytes before write'),
        })
    bykind = {'code': [], 'data': []}
    for w in writes:
        bykind[w['kind']].append((w['off'], w['off'] + w['len'], w['label']))
    for k, lst in bykind.items():
        lst.sort()
        for a, b in zip(lst, lst[1:]):
            assert a[1] <= b[0], 'overlap %s %s %s' % (k, a, b)

    # ---------- markers (from stock; avoid all write windows + fixup bytes) ----------
    allbytes = stock
    code_avoid = set(stock_resolved)
    for w in writes:
        if w['kind'] == 'code': code_avoid.update(range(w['off'] - 16, w['off'] + w['len'] + 16))
    data_avoid = set(range(FIXUP_DATA_MIN, DATA_SIZE))
    for w in writes:
        if w['kind'] == 'data': data_avoid.update(range(w['off'] - 16, w['off'] + w['len'] + 16))
    CODE_PAGES = (CODE_SIZE + S + 4095) // 4096
    DATA_PAGES = (DATA_SIZE + D + 4095) // 4096
    def code_range(pg): return max(0, pg * 0x1000 - S), min(CODE_SIZE, (pg + 1) * 0x1000 - S)
    def data_range(pg): return max(0, pg * 0x1000 - D), min(DATA_SIZE, DATA_STATIC_END, (pg + 1) * 0x1000 - D)
    def choose(kind, pages, shift, range_fn, avoid, marker_len=12):
        out = {}; used_first = set()
        base0 = CODE_START if kind == 'code' else DATA_START
        for pg in pages:
            lo, hi = range_fn(pg)
            chosen = []
            pos_list = list(range(lo, max(lo, hi - marker_len) + 1))
            if pos_list:
                mid = len(pos_list) * 3 // 10
                pos_list = pos_list[mid:] + pos_list[:mid]
            for pos in pos_list:
                if len(chosen) >= 3: break
                seg = allbytes[base0 + pos:base0 + pos + marker_len]
                if len(seg) < marker_len or 0xff in seg: continue
                if any((pos + i) in avoid for i in range(marker_len)): continue
                if allbytes.count(seg) != 1: continue
                if seg[0] in used_first: continue
                used_first.add(seg[0])
                chosen.append({'rank': 'primary' if not chosen else 'fallback%d' % len(chosen),
                               'file_off': pos, 'bytes': seg.hex(), 'first_byte': '0x%02x' % seg[0],
                               'expected_page_off': (pos + shift) & 0xfff,
                               'expected_page': (pos + shift) >> 12})
            out['%s_page_%d' % (kind, pg)] = chosen
        return out
    markers = {}
    markers.update(choose('code', range(CODE_PAGES), S, code_range, code_avoid))
    markers.update(choose('data', [pg for pg in range(DATA_PAGES) if data_range(pg)[0] < data_range(pg)[1]],
                          D, data_range, data_avoid))

    marker_doc = {
        'meta': {
            'module': 'net_rim_crypto-10', 'os': '7.1.0.1098', 'target': target,
            'stock_sha256': sha(stock), 'final_sha256': sha(final), 'm1_sha256': sha(m1),
            'code_start': CODE_START, 'data_start': DATA_START,
            'code_size': CODE_SIZE, 'data_size': DATA_SIZE,
            'S_default': hex(S), 'D_default': hex(D),
            'code_pages': CODE_PAGES, 'data_pages': DATA_PAGES, 'marker_len': 12,
            'note': 'markers are 12B, 0xFF-free, unique in whole stock .cod, away from loader fixup sites and '
                    'all patch/write windows. Calibrate S/D on device: SHIFT=((found&0xfff)-(file_off&0xfff))&0xfff.',
            'runtime_addr_rule': 'code: page_base[(off+S)>>12]+((off+S)&0xfff); data analog with D',
        },
        'page_origins': {
            'code': [{'page': p, 'file_start': max(0, p * 0x1000 - S), 'file_end': min(CODE_SIZE, (p + 1) * 0x1000 - S)}
                     for p in range(CODE_PAGES)],
            'data': [{'page': p, 'file_start': max(0, p * 0x1000 - D), 'file_end': min(DATA_SIZE, (p + 1) * 0x1000 - D)}
                     for p in range(DATA_PAGES)],
            'rule': 'page k holds file offsets [k*0x1000 - SHIFT, (k+1)*0x1000 - SHIFT)',
        },
        'markers': markers,
    }
    pat = []
    idx = 0
    for key in sorted(markers, key=lambda k: (0 if k.startswith('code') else 1, int(k.rsplit('_', 1)[1]))):
        prim = [m for m in markers[key] if m['rank'] == 'primary']
        if not prim: continue
        m = prim[0]; kind = 'code' if key.startswith('code') else 'data'
        pat.append({'name': key, 'kind': kind, 'slot': 0x100 + 8 * idx, 'marker_hex': m['bytes'],
                    'marker_len': 12, 'file_off': m['file_off'], 'expected_page': m['expected_page'],
                    'expected_page_off': m['expected_page_off']})
        idx += 1
    pat_doc = {'meta': {'format': '342 PAT [name, slot, bytes]', 'count': len(pat), 'slots_out_base': 0x100,
                        'slots_out_need_bytes': 8 * len(pat)}, 'pat': pat}

    write_doc = {
        'meta': {
            'module': 'net_rim_crypto-10', 'os': '7.1.0.1098', 'target': target,
            'stock_sha256': sha(stock), 'final_sha256': sha(final), 'm1_sha256': sha(m1),
            'm2_source': (str(M2_TBL.relative_to(ROOT)) if m2tbl else None),
            'S_default': hex(S), 'D_default': hex(D),
            'final_cod': str(final_path.relative_to(ROOT)),
            'write_order': '1) prechecks (skip stock_fixup_sites_inside bytes, size=width); 2) write chunks; '
                           '3) copy runtime donor operand bytes into fixup checklist holes AFTER cave writes; '
                           '4) flush D/I cache + TLB for modified pages.',
            'data_fixup_tables_excluded': 'data >= 0x6c5a (loader-used tables) are NOT written in RAM staging',
            'page_boundary_note': 'chunks split at 4KB runtime page boundaries; regenerate with calibrated --S/--D after scan',
        },
        'page_map': {k: sorted(set(v['needed_by'])) for k, v in sorted(page_map.items())},
        'writes': entries, 'n_writes': len(entries),
        'n_chunks': sum(len(e['chunks']) for e in entries),
    }
    fixup_doc = {
        'meta': {
            'target': target,
            'note': 'Every hole is a placeholder (0xff bytes) left in the final cod inside a modified code range; '
                    'the stock loader resolved stock sites of the same member/classref at load. RAM staging reads '
                    'the donor operand bytes from the live stock module and writes them to the hole.',
            'rule': 'runtime_write.hole_bytes = runtime_read.donor_bytes (width from table: routine/static=4, virtual/classCode=2)',
            'S_default': hex(S), 'D_default': hex(D),
        },
        'sites': holes, 'count': len(holes),
    }

    (HERE / ('staging_1098_%sruntime_writes.json' % suffix)).write_text(json.dumps(write_doc, indent=1))
    (HERE / ('staging_1098_%smarkers.json' % suffix)).write_text(json.dumps(marker_doc, indent=1))
    (HERE / ('staging_1098_%sscan_pat.json' % suffix)).write_text(json.dumps(pat_doc, indent=1))
    (HERE / ('staging_1098_%sfixup_checklist.json' % suffix)).write_text(json.dumps(fixup_doc, indent=1))

    print('target:', target, 'final sha:', sha(final))
    print('writes:', len(entries), 'chunks:', write_doc['n_chunks'], 'pages:', sorted(write_doc['page_map']))
    print('holes:', len(holes), 'widths:', sorted({h['width'] for h in holes}), 'no donor:', [hex(h['site']) for h in holes if not h['donor_candidates']])
    print('marker counts:', {k: len(v) for k, v in markers.items() if not v} or 'all present')


if __name__ == '__main__':
    main()
