#!/usr/bin/env python3
"""Print the Array.prototype.sort map for sfi_extract/anon_sec3_elf (342 JSC)."""
import struct
import sys

ELFR = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/sfi_extract/anon_sec3_elf'
RO_OFF, RO_VA, RO_SIZE = 0x34, 0x630000, 0x79fadc

def load():
    d = open(ELFR, 'rb').read()
    assert d[:4] == b'\x7fELF'
    return d

def va2off(va):
    if RO_VA <= va < RO_VA + RO_SIZE:
        return RO_OFF + va - RO_VA
    raise ValueError(hex(va))

def off2va(o):
    return RO_VA + o - RO_OFF

def cstr(d, va):
    o = va2off(va)
    e = d.find(b'\x00', o)
    s = d[o:e]
    return s.decode('ascii', 'replace') if s and all(32 <= c < 127 for c in s) else None

def main():
    d = load()
    print('ELF', ELFR, 'size', len(d))
    print('\nArrayPrototype builtin table @ VA 0xc457c0 (entry 0x14 bytes):')
    base = 0xc457c4
    o = va2off(base)
    i = 0
    while True:
        name_v, fld1, code, attr, zero = struct.unpack_from('<5I', d, o + i * 0x14)
        if name_v == 0:
            break
        try:
            name = cstr(d, name_v)
        except ValueError:
            name = None
        if name is None:
            break
        print('  %-12s name_va=%#010x code_va=%#010x attr=%d' % (name, name_v, code, attr))
        i += 1
        if i > 40:
            break
    print('\nKey VAs:')
    for va, role in [
        (0x6782e4, 'Array.prototype.sort builtin dispatcher (Thumb)'),
        (0x686100, 'JSArray sort, default/no-comparator path'),
        (0x68650a, 'JSArray sort with comparator; caches r5=[this+0x34] at 0x68650e'),
        (0x686a2e, 'sort arg-count precheck; may tail-call 0x68650a'),
        (0xbdef7c, 'tree insert -> comparator callback'),
        (0xb7998e, 'tree cleanup helper'),
    ]:
        print('  %#010x file %#08x  %s' % (va, va2off(va), role))
    print('\nVulnerable dense path markers in 0x68650a:')
    markers = [
        (0x68650e, 'ldr r5,[r0,#0x34]   ; cache m_storage'),
        (0x68651a, 'ldr r1,[r5]        ; m_length'),
        (0x686532, 'ldr r0,[r5,#8]     ; m_sparseValueMap'),
        (0x686770, 'ldr r1,[r5+r4*8+0x18] ; reads cached vector'),
        (0x686798, 'bl 0xbdef7c        ; tree insert -> JS comparator'),
        (0x6867e4, 'ldr sl,[r5,#8]     ; dense/sparse decision on cached ptr'),
        (0x6867ec, 'beq 0x686896       ; dense: no reload'),
        (0x686826, 'ldr r5,[fp,#0x34]  ; sparse path reloads m_storage'),
        (0x68691a, 'str r0,[r2,#0x18]  ; dense write-back via stale r5'),
        (0x6869b2, 'undefined fill: tag 0xfffffffa via stale r5'),
        (0x6869cc, 'hole fill: tag 0xfffffff9 via stale r5'),
        (0x6869e0, 'str r7,[r5,#4]     ; m_numValuesInVector on stale storage'),
    ]
    for va, txt in markers:
        print('  %#010x file %#08x  %s' % (va, va2off(va), txt))
    print('\nLayout: JSArray +0x2c=m_vectorLength, +0x34=m_storage;')
    print('        ArrayStorage +0x00=m_length, +0x04=m_numValuesInVector,')
    print('        +0x08=m_sparseValueMap, +0x18=m_vector payload, +0x1c=tag')
    return 0

if __name__ == '__main__':
    sys.exit(main())
