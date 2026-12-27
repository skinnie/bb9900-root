#!/usr/bin/env python3
"""Emit a concrete flat RAM write plan from calibrated page bases.

Inputs:
  staging_1098_runtime_writes.json, staging_1098_fixup_checklist.json (this dir)
  bases json produced by staging_1098_calibrate.py
Output: plan json with ops in order:
  1) prechecks: list of {addr, expect_hex, note}  (stock_old bytes; bytes listed in
     stock_fixup_sites_inside are excluded because stock loader resolved them at load)
  2) writes: list of {addr, bytes_hex, label}
  3) donor_copies: list of {src_addr, dst_addr, len:2, label}  (read runtime donor operand -> write cave site)
     applied AFTER cave writes; stage should verify all donor_candidates read the same 2 bytes.
  4) flush_pages: code/data runtime page bases touched (D-cache/I-cache flush + MMU page remap as on 342).
"""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
CODE_START, DATA_START = 44, 53040

def load_bases(path):
    d = json.loads(Path(path).read_text())
    bases = {'code': {}, 'data': {}}
    for kind in ('code', 'data'):
        for pg, a in d['bases'][kind].items():
            bases[kind][int(pg)] = int(a, 16) if isinstance(a, str) else int(a)
    return d, bases

def main():
    if len(sys.argv) < 2:
        print('usage: staging_1098_emit_plan.py <bases.json> [out_plan.json]'); sys.exit(2)
    d, bases = load_bases(sys.argv[1])
    S = int(d.get('code_shift', '0x190'), 16)
    D = int(d.get('data_shift', '0x4f4'), 16)
    writes = json.loads((HERE / 'staging_1098_runtime_writes.json').read_text())
    fixups = json.loads((HERE / 'staging_1098_fixup_checklist.json').read_text())
    prechecks, wops, donors = [], [], []
    for e in writes['writes']:
        kind = e['kind']; sh = S if kind == 'code' else D
        skip = set()
        for fi in e['stock_fixup_sites_inside']:
            o = fi['site']
            # conservative skip: 2 bytes at site (routine tables 4B: stock fixup site site..site+3)
            skip.update(range(o - e['file_off'], o - e['file_off'] + 4))
        old = bytes.fromhex(e['stock_old']); new = bytes.fromhex(e['new'])
        for ch in e['chunks']:
            base = bases[kind].get(ch['page'])
            if base is None:
                raise SystemExit('missing %s page %d base' % (kind, ch['page']))
            addr = base + ch['page_off']
            # precheck chunk minus skip bytes
            pre = []
            for i in range(ch['len']):
                rel = (ch['file_off'] + i) - e['file_off']
                if rel in skip: continue
                pre.append({'addr': hex(addr + i), 'expect': '%02x' % old[rel]})
            if pre:
                prechecks.append({'label': e['label'], 'checks': pre})
            wops.append({'addr': hex(addr), 'bytes_hex': ch['bytes'],
                         'label': e['label'], 'kind': kind, 'page': ch['page'],
                         'file_off': hex(ch['file_off'])})
    for fs in fixups['sites']:
        sh = S
        def at(off):
            pg = (off + sh) >> 12; po = (off + sh) & 0xfff
            base = bases['code'].get(pg)
            if base is None: raise SystemExit('missing code page %d for fixup donor/dst' % pg)
            return base + po
        donors.append({'dst_addr': hex(at(fs['site'])), 'candidate_src_addrs': [hex(at(c)) for c in fs['donor_candidates']],
                       'len': 2, 'label': '%s [%s]' % (fs['semantic'], fs['table'])})
    pages = set()
    for w in wops:
        pages.add((w['kind'], w['page']))
    flush = sorted(hex(bases[k][p]) for k, p in pages)
    plan = {'code_shift': hex(S), 'data_shift': hex(D),
            'prechecks': prechecks, 'writes': wops, 'donor_copies': donors, 'flush_page_bases': flush,
            'n_precheck_groups': len(prechecks), 'n_precheck_bytes': sum(len(p['checks']) for p in prechecks),
            'n_writes': len(wops), 'n_donor_copies': len(donors)}
    js = json.dumps(plan, indent=1)
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(js)
    print('precheck bytes %d, writes %d, donor_copies %d, flush pages %d' % (
        plan['n_precheck_bytes'], plan['n_writes'], plan['n_donor_copies'], len(flush)))

if __name__ == '__main__':
    main()
