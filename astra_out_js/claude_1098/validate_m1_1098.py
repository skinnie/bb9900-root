#!/usr/bin/env python3
"""Validate the 1098 M1 existing-handlers patch set (OFFLINE, read-only).

Applies patch_image_1098 to a fresh stock .cod (prechecks), then checks:
  1. size-neutral: .cod stays 85504; code 52996; data 31784.
  2. every cave decodes clean, CFI/stack OK (no underflow/merge mismatch), peak == expected.
  3. cave fit + no overlap in the verifyCert cave window; cke fits WTLS window.
  4. terminal goto_w targets resolve to the expected live addresses.
  5. all four data fixup tables reparse; virtualRoutineFixups still ends at classCodeFixups (30060);
     table byte-sizes unchanged (net-zero).
  6. entry patches present with correct bytes.
Prints PASS/FAIL per check and an overall verdict. Does not touch the device.
"""
import sys, struct
from pathlib import Path
BASE = Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/claude_1098')
sys.path.insert(0, str(BASE))
import patch_image_1098 as PI
import data_roundtrip_1098 as DR
import cave_stack_1098 as CS
import ext_bytesim as EBS
from coddis_1098 import decode_insns

CODE_START = 44
PASS = []; FAIL = []


def chk(cond, label):
    (PASS if cond else FAIL).append(label)
    print(('  PASS ' if cond else '  FAIL ') + label)
    return cond


def term_goto_w(code, base, length):
    """Return target of the cave's last instruction if it is goto_w, else None."""
    ins = list(decode_insns(bytearray(code), 0, length))
    p, sz, op, nm, d = ins[-1]
    if nm == 'goto_w':
        disp = struct.unpack_from('<h', bytes(code), p + 1)[0]
        return base + p + 1 + disp, nm
    return None, nm


def main():
    cod = bytearray(PI.COD.read_bytes())
    try:
        cod2, log = PI.apply(cod, verbose=False)
        chk(True, 'patch_image applied (all original-byte prechecks passed)')
    except Exception as e:
        chk(False, 'patch_image apply: %s' % e); summarize(); return

    # 1) sizes
    chk(len(cod2) == PI.COD_SIZE, 'size-neutral .cod == 85504')
    code = bytes(cod2[CODE_START:CODE_START + PI.CODE_SIZE])

    # 2+4) caves: stack/CFI + terminal goto_w
    caves = PI.build_caves()
    EXPECT_PEAK = {'cave_ext': 2, 'cave_ske': 8, 'cave_keyex_tls': 3, 'cave_keyex_ssl': 3,
                   'cave_ccs': 2, 'cave_cke': 9}
    EXPECT_GOTO = {0x4005: 0x289d, 0x4079: 0x5f1a, 0x40a9: 0x13e6, 0x3f71: 0x1fe4}
    ov_map = {'cave_ske': {0x1e: (2, 0)}}
    for o, (nm, b) in sorted(caves.items()):
        # decode-clean
        try:
            list(decode_insns(bytearray(b), 0, len(b)))
            dec_ok = True
        except Exception:
            dec_ok = False
        chk(dec_ok, '%s decodes clean' % nm)
        # stack/CFI
        try:
            peak, errs = CS.analyze(bytearray(b), 0, len(b), 0, nm, overrides=ov_map.get(nm))
            chk(not errs, '%s CFI clean (no underflow/merge errors)' % nm)
            chk(peak == EXPECT_PEAK[nm], '%s peak stack == %d (got %d)' % (nm, EXPECT_PEAK[nm], peak))
        except Exception as e:
            chk(False, '%s stack analyze: %s' % (nm, e))
        # terminal goto_w target
        if o in EXPECT_GOTO:
            tgt, kind = term_goto_w(b, o, len(b))
            chk(tgt == EXPECT_GOTO[o], '%s terminal goto_w -> 0x%s (want 0x%x)'
                % (nm, ('%x' % tgt) if tgt else str(kind), EXPECT_GOTO[o]))

    # 2b) cave_ext byte-stream: reconstruct exact wire bytes + parse as TLS extensions (MAIN UPDATE 13)
    try:
        ext_cave = caves[0x3f71][1]
        ok_ext, txt, exts = EBS.report(ext_cave, expect_types=[0xff01, 0x000a, 0x000d, 0x000b])
        chk(ok_ext, 'cave_ext wire bytes parse as 4 well-formed extensions (reneg/groups/sigalgs/pointfmt)')
        # spot-check key data payloads
        byt = {t: d for t, l, d in exts}
        chk(byt.get(0x000a) == bytes.fromhex('00020017'), 'supported_groups = secp256r1 (0x0017)')
        chk(byt.get(0x000d) == bytes.fromhex('000404010403'), 'signature_algorithms = rsa_sha256 + ecdsa_sha256')
        chk(byt.get(0x000b) == bytes.fromhex('0100'), 'ec_point_formats = uncompressed')
        chk(byt.get(0xff01) == bytes.fromhex('00'), 'renegotiation_info = empty')
    except Exception as e:
        chk(False, 'cave_ext extension parse: %s' % e)

    # 3) cave fit + no overlap (verifyCert window)
    vc = sorted([(o, len(b)) for o, (n, b) in caves.items() if PI.CAVE_WIN[0] <= o < PI.CAVE_WIN[1]])
    used = vc[-1][0] + vc[-1][1] - PI.CAVE_WIN[0]
    ok = True; e = PI.CAVE_WIN[0]
    for o, l in vc:
        ok = ok and (o >= e) and (o + l <= PI.CAVE_WIN[1]); e = o + l
    chk(ok, 'verifyCert caves fit & no overlap (used %d / %d B)' % (used, PI.CAVE_WIN[1] - PI.CAVE_WIN[0]))
    cke = caves[0xbe69][1]
    chk(0xbe69 + len(cke) <= PI.WTLS_WIN[1], 'cave_cke fits WTLS window (%dB)' % len(cke))

    # 5) data tables reparse on patched .cod
    EXPECT_TBL = {'routineFixups': 1378, 'staticRoutineFixups': 1132, 'virtualRoutineFixups': 3400}
    for name, rel in DR.TABLES.items():
        cnt, fo, end, members = DR.parse_table(cod2, rel)
        chk(end - fo == EXPECT_TBL[name], 'table %s size == %d (got %d)' % (name, EXPECT_TBL[name], end - fo))
    _, _, vend, _ = DR.parse_table(cod2, DR.TABLES['virtualRoutineFixups'])
    chk(vend - DR.DATA_START == DR.NEXT_TABLE_REL, 'virtualRoutineFixups ends at classCodeFixups (30060)')
    cnt2, fo2, end2, entries = DR.parse_classcode(cod2)
    chk(end2 - fo2 == 1116, 'classCodeFixups size == 1116 (got %d)' % (end2 - fo2))
    # confirm cave sites now registered
    _, _, _, vmembers = DR.parse_table(cod2, DR.TABLES['virtualRoutineFixups'])
    allsites = set().union(*[set(offs) for ref, offs in vmembers])
    for s in (0x4007, 0x400d, 0x4013, 0x4019, 0x4024, 0xbe77, 0xbefb, 0xbf02):
        chk(s in allsites, 'vrt cave site 0x%x registered' % s)
    ccsites = set().union(*[set(offs) for cref, offs in entries])
    for s in (0xbe6a, 0x402c, 0xbe86):
        chk(s in ccsites, 'classcode cave site 0x%x registered' % s)

    # 6) spot-check key entry patches present
    for off, _, newh, label in PI.BYTE_PATCHES:
        new = bytes.fromhex(newh)
        chk(bytes(code[off:off + len(new)]) == new, 'entry/inline applied: %s' % label)

    summarize()


def summarize():
    print('\n==== M1 1098 existing-handlers validation ====')
    print('PASS: %d   FAIL: %d' % (len(PASS), len(FAIL)))
    if FAIL:
        print('FAILURES:')
        for f in FAIL:
            print('  - ' + f)
        print('VERDICT: NOT READY')
    else:
        print('VERDICT: existing-handlers patch set VALIDATES (profile RE pieces still pending).')


if __name__ == '__main__':
    main()
