#!/usr/bin/env python3
"""Self-contained 1098 net_rim_crypto-10 module reader: classes, methods, routine headers.

Reads the extracted 1098 code+data sections (not the live device). Routine-header format and
class/method tables follow cod10.py (the device-verified 342 toolchain), applied to the 1098
sections. Used to locate methods, read/plan maxStack/maxLocals bumps, and validate.

Routine header (immediately before code_offset `co`):
  flag1 = code[co-5] > 1  -> 9-byte header  <HHBBHB> = ret, proto, w(bc_len+2), attrs, nm, sm
                             maxStack = sm @ co-1 ; maxLocals implicit (compact)
  else                    -> 14-byte header <HHHHHBBBB> = nm, proto, ret, w, attrs, sm, ml, xx, ms
                             maxStack = sm @ co-6, maxLocals = ml @ co-5
Name ident offset: flag1 -> u16 @ co-3 ; else u16 @ co-14 ; resolved via dec() in the data section.
"""
import struct, sys
from pathlib import Path
sys.path.insert(0, '/tmp/opencode')
from parse_cod_modules import dec, DECODE  # noqa: E402  (import-time safe; does not read PAYLOAD)

BASE = Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/claude_1098')


class Cod10_1098:
    def __init__(self, code=None, data=None):
        self.code = bytearray(code if code is not None else (BASE / 'net_rim_crypto-10_1098_code.bin').read_bytes())
        self.data = bytearray(data if data is not None else (BASE / 'net_rim_crypto-10_1098_data.bin').read_bytes())
        self.nclass = self.data[5]
        self.class_ptrs = [struct.unpack_from('<H', self.data, 52 + 2 * i)[0] for i in range(self.nclass)]

    def ident(self, off):
        try:
            return dec(self.data, off)
        except Exception as e:
            return '<ERR %s>' % hex(off)

    def routine_hdr(self, co):
        """Return dict(flag1, hdr_off, sm_off, ml_off, maxStack, maxLocals, attrs, bc_len, name)."""
        c = self.code
        flag1 = c[co - 5] > 1
        if flag1:
            hdr = co - 9
            ret, proto, w, attrs, nm, sm = struct.unpack_from('<HHBBHB', c, hdr)
            bc_len = w - 2
            name = self.ident(struct.unpack_from('<H', c, co - 3)[0])
            return dict(flag1=True, hdr=hdr, sm_off=co - 1, ml_off=None,
                        maxStack=sm, maxLocals=None, attrs=attrs, bc_len=bc_len, name=name, co=co)
        else:
            hdr = co - 14
            nm, proto, ret, w, attrs, sm, ml, xx, ms = struct.unpack_from('<HHHHHBBBB', c, hdr)
            name = self.ident(struct.unpack_from('<H', c, co - 14)[0])
            return dict(flag1=False, hdr=hdr, sm_off=co - 6, ml_off=co - 5,
                        maxStack=sm, maxLocals=ml, ms=ms, attrs=attrs, bc_len=w, name=name, co=co)

    def class_info(self, ordinal):
        off = self.class_ptrs[ordinal]
        pkg = self.ident(struct.unpack_from('<H', self.data, off)[0])
        cls = self.ident(struct.unpack_from('<H', self.data, off + 2)[0])
        cs, ce, attrs = struct.unpack_from('<HHH', self.data, off + 18)
        vrt, nvrt, srt, flds = struct.unpack_from('<HHHH', self.data, off + 24)
        methods = []
        for kind, lo, hi in [('virtual', vrt, nvrt), ('nonvirtual', nvrt, srt), ('static', srt, flds)]:
            for k in range((hi - lo) // 2):
                co = struct.unpack_from('<H', self.data, off + lo + 2 * k)[0]
                if co:
                    methods.append((kind, k, co))
        return dict(ordinal=ordinal, off=off, pkg=pkg, cls=cls, cs=cs, ce=ce, attrs=attrs, methods=methods)

    def all_methods(self):
        """Yield (ordinal, pkg, cls, kind, slot, co, name)."""
        for o in range(self.nclass):
            try:
                ci = self.class_info(o)
            except Exception:
                continue
            for kind, k, co in ci['methods']:
                try:
                    nm = self.routine_hdr(co)['name']
                except Exception:
                    nm = '<unres>'
                yield (o, ci['pkg'], ci['cls'], kind, k, co, nm)

    def find(self, name_substr):
        return [m for m in self.all_methods() if name_substr.lower() in m[6].lower()]


if __name__ == '__main__':
    m = Cod10_1098()
    print('nclass', m.nclass)
    import re
    want = sys.argv[1:] or ['getKeyExchangeAlgorithm', 'clientHello', 'clientKeyExchange',
                            'serverKeyExchange', 'checkCipherSuite', 'getConnectionState',
                            'getPublicKeyAlgorithm', 'getPriority']
    for w in want:
        print('\n==', w, '==')
        for (o, pkg, cls, kind, k, co, nm) in m.find(w):
            h = m.routine_hdr(co)
            print(f"  #{o} {cls}.{nm} {kind}[{k}] co=0x{co:x} flag1={h['flag1']} "
                  f"maxStack={h['maxStack']} maxLocals={h['maxLocals']} attrs={h['attrs']:#x}")
