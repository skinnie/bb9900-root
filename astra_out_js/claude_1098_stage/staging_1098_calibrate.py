#!/usr/bin/env python3
"""Calibrate 1098 code/data runtime page mapping from scan-stub marker results.

Input: JSON { "<marker name>": "0x<found runtime addr>", ... } (names from staging_1098_scan_pat.json,
e.g. "code_page_4": "0x45a3a4c9", "data_page_3": "0x436ec374").
Output: JSON bases map {"code": {"<page>": "0x..."}, "data": {...}, "S": "0x190", "D": "0x4f4", ...}
Fails loudly on inconsistent S/D or misaligned pages.
"""
import json, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
pat = json.loads((HERE / 'staging_1098_scan_pat.json').read_text())['pat']
by_name = {e['name']: e for e in pat}

def main():
    if len(sys.argv) < 2:
        print('usage: staging_1098_calibrate.py <scan_results.json> [out_bases.json]'); sys.exit(2)
    res = json.loads(Path(sys.argv[1]).read_text())
    shifts = {'code': {}, 'data': {}}
    bases = {'code': {}, 'data': {}}
    for name, addr in res.items():
        val = int(addr, 16) if isinstance(addr, str) else int(addr)
        if val == 0: continue
        e = by_name[name]; kind = e['kind']
        low = val & 0xfff
        s = (low - (e['file_off'] & 0xfff)) & 0xfff
        shifts[kind][name] = s
        page = (e['file_off'] + s) >> 12
        base = val & ~0xfff
        if page != e['expected_page']:
            raise SystemExit('marker %s: calibrated page %d != expected %d (S=0x%x)' % (name, page, e['expected_page'], s))
        bases[kind][str(page)] = hex(base)
    out = {}
    for kind in ('code', 'data'):
        sv = set(shifts[kind].values())
        if len(sv) != 1:
            raise SystemExit('%s shift inconsistent across markers: %s' % (kind, shifts[kind]))
        out[kind + '_shift'] = hex(sv.pop())
    out['bases'] = bases
    js = json.dumps(out, indent=1)
    if len(sys.argv) > 2:
        Path(sys.argv[2]).write_text(js)
    print(js)

if __name__ == '__main__':
    main()
