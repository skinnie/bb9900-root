#!/usr/bin/env python3
"""Emit a concrete flat RAM plan from calibrated page bases (target-aware).

usage: staging_1098_emit_plan.py <bases.json> [out_plan.json] [--suffix <prefix>]
Reads staging_1098_<suffix>runtime_writes.json + fixup_checklist.json.
Order of operations encoded:
  1) donor_reads   : read runtime operand bytes from stock donor sites BEFORE modifying the module
  2) prechecks     : verify stock_old bytes (skip byte ranges in stock_fixup_sites_inside)
  3) writes        : write final bytes (holes excluded)
  4) donor_writes  : write donor values into the fixup holes (width 2 or 4)
  5) flush_page_bases : pages to flush (D/I cache + TLB as on 342)
"""
import argparse, json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('bases')
    ap.add_argument('out', nargs='?')
    ap.add_argument('--suffix', default='')
    args = ap.parse_args()
    d = json.loads(Path(args.bases).read_text())
    bases = {'code': {}, 'data': {}}
    for kind in ('code', 'data'):
        for pg, a in d['bases'][kind].items():
            bases[kind][int(pg)] = int(a, 16) if isinstance(a, str) else int(a)
    S = int(d.get('code_shift', '0x190'), 16)
    D = int(d.get('data_shift', '0x4f4'), 16)
    writes = json.loads((HERE / ('staging_1098_%sruntime_writes.json' % args.suffix)).read_text())
    fixups = json.loads((HERE / ('staging_1098_%sfixup_checklist.json' % args.suffix)).read_text())
    def addr(kind, off):
        sh = S if kind == 'code' else D
        pg = (off + sh) >> 12; po = (off + sh) & 0xfff
        base = bases[kind].get(pg)
        if base is None: raise SystemExit('missing %s page %d base for off 0x%x' % (kind, pg, off))
        return base + po
    prechecks, wops = [], []
    for e in writes['writes']:
        kind = e['kind']
        old = bytes.fromhex(e['stock_old'])
        skip = set()
        for fi in e['stock_fixup_sites_inside']:
            o = fi['site'] - e['file_off']
            skip.update(range(o, o + fi['width']))
        for ch in e['chunks']:
            a = addr(kind, ch['file_off'])
            pre = []
            for i in range(ch['len']):
                rel = (ch['file_off'] + i) - e['file_off']
                if rel in skip: continue
                pre.append({'addr': hex(a + i), 'expect': '%02x' % old[rel]})
            if pre: prechecks.append({'label': e['label'], 'checks': pre})
            wops.append({'addr': hex(a), 'bytes_hex': ch['bytes'], 'label': e['label'],
                         'kind': kind, 'page': ch['page'], 'file_off': hex(ch['file_off'])})
    donor_reads, donor_writes = [], []
    for i, h in enumerate(fixups['sites']):
        if not h['donor_candidates']: raise SystemExit('hole 0x%x has no donor candidates' % h['site'])
        donor_reads.append({'id': 'H%d' % i, 'role': h['role'], 'len': h['width'],
                            'src_candidate_addrs': [hex(addr('code', c)) for c in h['donor_candidates']],
                            'dst_hole_addr': hex(addr('code', h['site']))})
        donor_writes.append({'id': 'H%d' % i, 'dst_addr': hex(addr('code', h['site'])),
                             'len': h['width'], 'role': h['role']})
    pages = {(w['kind'], w['page']) for w in wops}
    flush = sorted(hex(bases[k][p]) for k, p in pages)
    plan = {
        'target': writes['meta']['target'], 'final_sha256': writes['meta']['final_sha256'],
        'code_shift': hex(S), 'data_shift': hex(D),
        'donor_reads': donor_reads, 'prechecks': prechecks, 'writes': wops,
        'donor_writes': donor_writes, 'flush_page_bases': flush,
        'n_precheck_groups': len(prechecks),
        'n_precheck_bytes': sum(len(p['checks']) for p in prechecks),
        'n_writes': len(wops), 'n_donor_holes': len(donor_writes),
        'rule': 'execute donor_reads first (before writes); donor_reads candidate addresses must all agree',
    }
    js = json.dumps(plan, indent=1)
    if args.out: Path(args.out).write_text(js)
    print('target=%s precheck_bytes=%d writes=%d donor_holes=%d flush_pages=%d' % (
        plan['target'], plan['n_precheck_bytes'], plan['n_writes'], plan['n_donor_holes'], len(flush)))

if __name__ == '__main__':
    main()
