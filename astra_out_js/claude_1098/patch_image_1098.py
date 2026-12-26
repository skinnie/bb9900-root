#!/usr/bin/env python3
"""Apply the 1098 M1 existing-handlers patch set to the stock crypto-10 sections (OFFLINE).

Reads the extracted stock code+data, applies every code patch with an original-byte precheck
(nothing is written unless the stock byte matches), applies the proven net-zero data patch, and
writes the patched sections to the scratchpad. Does NOT touch the device or live staging.

Patch set (existing handlers only; profile RE pieces come later):
  CAVES (verifyCert cave 0x3f71..0x4142 + WTLS cave 0xbe69):
    cave_ext@0x3f71(148) cave_ske@0x4005(116) keyex_tls@0x4079(48) keyex_ssl@0x40a9(48) ccs@0x40d9(25)
    cave_cke@0xbe69(161)
  INLINE/ENTRY (old->new, prechecked):
    0x3f70 41->1f (verifyCert trust bypass, opens cave)
    0x764a 8a->8c (getCipherSuites ishr fix)
    0x1f9a 671893->a2d61f (clientHello splice -> cave_ext; returns 0x1fe4)
    0x5f15 6d155e->a263e1 (getKeyEx TLS -> keyex_tls cave)
    0x13e1 6d0721->a2c72c (getKeyEx SSL -> keyex_ssl cave)
    0x42cf 3fa74f->a209fe (checkCipherSuite -> ccs cave)
    0x701c b9ffff->a24c4e (clientKeyExchange EC arm -> cave_cke)
  SWITCH REPOINTS (size-neutral disp edits):
    0x2480 1600->851b (SKE tableswitch targets[1]/id1 -> cave_ske)
    0x6fc8 1800->5400 (CKE lookupswitch key1 -> EC arm 0x701c -> cave_cke)
  HEADER BUMPS (maxStack/maxLocals, size-neutral):
    0x5f13 16->17  0x13df 16->17  0x245f 07->08  0x6faa 02->09  0x6fa8 05->07
  DATA PATCH: net-zero fixup repoints (data_roundtrip_1098), dataSize stays 31784.
"""
import sys
from pathlib import Path
BASE = Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/claude_1098')
sys.path.insert(0, str(BASE))
from emit_keyex_1098 import asm as kasm
import emit_ske_1098 as SKE
import emit_cke_1098 as CKE
import emit_ext as EXT
import struct

OUT = Path('/tmp/claude-1000/s/408790435756/scratchpad')

CAVE_CCS = bytes.fromhex('3fa74f23503a39990f3f3aaf723894032c18780301a1ef2318')
EXT_BASE = 0x3f71               # cave_ext base (fixed; verifyCert window start)


def _asm1(mod, base):
    b = mod.asm(base)
    return b[0] if isinstance(b, tuple) else b


def layout():
    """Pack the verifyCert-window caves sequentially from EXT_BASE (cave_ext grows with SNI, so the
    others shift right). Returns {name: base} and the assembled bytes for each."""
    ext = EXT.build(EXT_BASE)
    ske_base = EXT_BASE + len(ext)
    ske = _asm1(SKE, ske_base)
    kt_base = ske_base + len(ske)
    kt = kasm('tls', kt_base)[0]
    ks_base = kt_base + len(kt)
    ks = kasm('ssl', ks_base)[0]
    ccs_base = ks_base + len(ks)
    cke = _asm1(CKE, 0xbe69)
    return {
        'bases': {'ext': EXT_BASE, 'ske': ske_base, 'kt': kt_base, 'ks': ks_base, 'ccs': ccs_base, 'cke': 0xbe69},
        'caves': {EXT_BASE: ('cave_ext', ext), ske_base: ('cave_ske', ske), kt_base: ('cave_keyex_tls', kt),
                  ks_base: ('cave_keyex_ssl', ks), ccs_base: ('cave_ccs', CAVE_CCS), 0xbe69: ('cave_cke', cke)},
    }


def build_caves():
    return layout()['caves']


def _gw(opcode_off, target):
    """goto_w new_hex at opcode_off hitting target: a2 + s16 LE disp (disp = target-(opcode_off+1))."""
    return ('a2' + struct.pack('<h', target - (opcode_off + 1)).hex())


def build_byte_patches():
    b = layout()['bases']
    # (offset, old_hex, new_hex, label); cave-base-dependent entries computed from the layout.
    return [
        (0x3f70, '41', '1f', 'verifyCert trust-bypass'),
        (0x764a, '8a', '8c', 'getCipherSuites ishr'),
        (0x1f9a, '671893', _gw(0x1f9a, b['ext']), 'clientHello splice->cave_ext'),
        (0x5f15, '6d155e', _gw(0x5f15, b['kt']), 'getKeyEx TLS->keyex_tls cave'),
        (0x13e1, '6d0721', _gw(0x13e1, b['ks']), 'getKeyEx SSL->keyex_ssl cave'),
        (0x42cf, '3fa74f', _gw(0x42cf, b['ccs']), 'checkCipherSuite->ccs cave'),
        (0x701c, 'b9ffff', 'a24c4e', 'clientKeyExchange EC arm->cave_cke'),
        # Phase 3 item 2a (MAIN UPDATE 16): getConnectionState cipher-switch default disp (s16 LE @0x5cd3)
        # fc00 (->0x5dcf) -> bc00 (->0x5d8f AES128-CBC arm); routes 003C/C027/C023 (non-keys) to AES128. Matches 342.
        (0x5cd3, 'fc00', 'bc00', 'getConnectionState cipher default->AES128-CBC arm'),
        # SKE tableswitch targets[1] disp (i16 LE at 0x2480): target = 0x2480 + disp -> cave_ske base
        (0x2480, '1600', struct.pack('<h', b['ske'] - 0x2480).hex(), 'SKE tableswitch targets[1]->cave_ske'),
        (0x6fc8, '1800', '5400', 'CKE lookupswitch key1->EC arm 0x701c'),
        (0x5f13, '16', '17', 'getKeyEx TLS maxStack+1'),
        (0x13df, '16', '17', 'getKeyEx SSL maxStack+1'),
        (0x245f, '07', '08', 'serverKeyExchange maxStack 7->8'),
        (0x6faa, '02', '09', 'clientKeyExchange maxStack 2->9'),
        (0x6fa8, '05', '07', 'clientKeyExchange maxLocals 5->7'),
    ]


BYTE_PATCHES = build_byte_patches()

# verifyCert cave window and WTLS cave capacity
CAVE_WIN = (0x3f71, 0x4142)      # inclusive-exclusive usable
WTLS_WIN = (0xbe69, 0xc231)


COD = Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/crypto_orig_sibs/net_rim_crypto-10.cod')
CODE_START = 44          # code section file offset in the .cod
DATA_START = 53040       # data section file offset (== 44 + 52996)
CODE_SIZE = 52996
DATA_SIZE = 31784
COD_SIZE = 85504


def apply(cod: bytearray, verbose=True):
    """Apply all patches to a full .cod buffer (header+code+data+sig). Size-neutral."""
    log = []
    caves = build_caves()
    # 1) caves: fit + no overlap within verifyCert window (code-section offsets)
    vc = sorted([(o, b) for o, (n, b) in caves.items() if CAVE_WIN[0] <= o < CAVE_WIN[1]])
    end_prev = CAVE_WIN[0]
    for o, b in vc:
        assert o >= end_prev, 'cave overlap at 0x%x' % o
        assert o + len(b) <= CAVE_WIN[1], 'cave 0x%x overflows window' % o
        end_prev = o + len(b)
    for o, (n, b) in caves.items():
        if o == 0xbe69:
            assert o + len(b) <= WTLS_WIN[1], 'cke cave overflows WTLS window'
    # write caves at CODE_START + offset
    for o, (n, b) in sorted(caves.items()):
        cod[CODE_START + o:CODE_START + o + len(b)] = b
        log.append('cave %-16s @code0x%x %dB' % (n, o, len(b)))
    # 2) byte patches with original-byte precheck (code-section offsets)
    for off, oldh, newh, label in BYTE_PATCHES:
        old = bytes.fromhex(oldh); new = bytes.fromhex(newh)
        assert len(old) == len(new), label
        fo = CODE_START + off
        cur = bytes(cod[fo:fo + len(old)])
        assert cur == old, 'PRECHECK FAIL %s @code0x%x: have %s expect %s' % (label, off, cur.hex(), old.hex())
        cod[fo:fo + len(new)] = new
        log.append('patch %-34s @code0x%x %s->%s' % (label, off, oldh, newh))
    # 3) data patch (net-zero fixup repoints) via data_roundtrip (operates at DATA_START).
    #    cave_ske moved right when cave_ext grew for SNI -> its read/classref sites shift with it.
    import data_roundtrip_1098 as DR
    ske_base = layout()['bases']['ske']
    _, dlog = DR.apply_combined_patch(cod, ske_base=ske_base)
    log += ['data: ' + x for x in dlog]
    if verbose:
        print('\n'.join(log))
    return cod, log


if __name__ == '__main__':
    cod = bytearray(COD.read_bytes())
    assert len(cod) == COD_SIZE, 'unexpected .cod size %d' % len(cod)
    cod2, log = apply(cod)
    assert len(cod2) == COD_SIZE, 'COD SIZE CHANGED (not size-neutral)!'
    code2 = bytes(cod2[CODE_START:CODE_START + CODE_SIZE])
    data2 = bytes(cod2[DATA_START:DATA_START + DATA_SIZE])
    (OUT / 'crypto-10_1098_M1_patched.cod').write_bytes(cod2)
    (OUT / 'code_patched_1098.bin').write_bytes(code2)
    (OUT / 'data_patched_1098.bin').write_bytes(data2)
    print('\nOK: .cod=%d (code=%d data=%d) written to %s' % (len(cod2), len(code2), len(data2), OUT))
    print('NOTE: trailing 680B signature is now stale -> device re-sign required (handled downstream).')
