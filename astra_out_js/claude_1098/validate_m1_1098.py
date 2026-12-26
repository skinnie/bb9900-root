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
    lay = PI.layout(); caves = lay['caves']; BZ = lay['bases']
    EXPECT_PEAK = {'cave_ext': 4, 'cave_ske': 8, 'cave_keyex_tls': 3, 'cave_keyex_ssl': 3,
                   'cave_ccs': 2, 'cave_cke': 9}
    EXPECT_GOTO = {BZ['ske']: 0x289d, BZ['kt']: 0x5f1a, BZ['ks']: 0x13e6, BZ['ext']: 0x1fe4}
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

    # 2b) cave_ext byte-stream: reconstruct exact wire bytes + parse both paths (MAIN UPDATE 13/14 SNI)
    try:
        ext_cave = caves[BZ['ext']][1]
        # no-SNI (null host) path: the 4 base extensions
        exts0 = EBS.parse_extensions(EBS.simulate(ext_cave, host_len=None))
        t0 = [t for t, _, _ in exts0]
        chk(t0 == [0xff01, 0x000a, 0x000d, 0x000b], 'cave_ext null-host path = 4 base extensions')
        byt = {t: d for t, l, d in exts0}
        chk(byt.get(0x000a) == bytes.fromhex('00020017'), 'supported_groups = secp256r1 (0x0017)')
        chk(byt.get(0x000d) == bytes.fromhex('000404010403'), 'signature_algorithms = rsa_sha256 + ecdsa_sha256')
        chk(byt.get(0x000b) == bytes.fromhex('0100'), 'ec_point_formats = uncompressed')
        chk(byt.get(0xff01) == bytes.fromhex('00'), 'renegotiation_info = empty (initial ClientHello)')
        # SNI path: server_name prepended, structurally correct for multiple host lengths
        sni_ok = True
        for hl in (1, 11, 64, 255):
            exts = EBS.parse_extensions(EBS.simulate(ext_cave, host_len=hl))
            types = [t for t, _, _ in exts]
            snm = {t: d for t, _, d in exts}.get(0x0000)
            good = (types == [0x0000, 0xff01, 0x000a, 0x000d, 0x000b]) and snm is not None \
                and EBS.check_server_name(snm, hl)[0]
            sni_ok = sni_ok and good
        chk(sni_ok, 'cave_ext SNI path emits well-formed server_name for host_len in {1,11,64,255}')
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
    # confirm cave sites now registered (ske-relative sites shifted with the grown cave_ext)
    d = BZ['ske'] - 0x4005
    _, _, _, vmembers = DR.parse_table(cod2, DR.TABLES['virtualRoutineFixups'])
    allsites = set().union(*[set(offs) for ref, offs in vmembers])
    for s in (0x4007 + d, 0x400d + d, 0x4013 + d, 0x4019 + d, 0x4024 + d, 0xbe77, 0xbefb, 0xbf02):
        chk(s in allsites, 'vrt cave site 0x%x registered' % s)
    ccsites = set().union(*[set(offs) for cref, offs in entries])
    for s in (0xbe6a, 0x402c + d, 0xbe86):
        chk(s in ccsites, 'classcode cave site 0x%x registered' % s)

    # 6) spot-check key entry patches present
    for off, _, newh, label in PI.BYTE_PATCHES:
        new = bytes.fromhex(newh)
        chk(bytes(code[off:off + len(new)]) == new, 'entry/inline applied: %s' % label)

    # 7) keyex reachability (MAIN UPDATE 15): the offered suites normalize to map keys that resolve to
    #    ids 1,1,2 and never to a DH donor id (5-9/11). We check the cave's normalization targets against
    #    the verified stock map (SSL30 & TLS10 both: 0x01->1, 0x03->2).
    import emit_keyex_1098 as KX
    MAP = {0x00: 0, 0x01: 1, 0x02: 1, 0x03: 2, 0x04: 1, 0x05: 1, 0x08: 2, 0x09: 1, 0x0a: 1,
           0x0c: 3, 0x0d: 3, 0x0f: 4, 0x10: 4, 0x11: 7, 0x14: 9, 0x15: 8, 0x16: 8,
           0x17: 11, 0x18: 5, 0x19: 11, 0x1a: 5, 0x1b: 5}  # SSL30 verified dump
    DH_DONOR = {5, 6, 7, 8, 9, 11}
    ids = []
    for suite, key in KX.SUITES:
        rid = MAP.get(key)
        ids.append(rid)
        chk(rid is not None, 'keyex suite 0x%04x -> map key 0x%02x present in stock map' % (suite, key))
        chk(rid not in DH_DONOR, 'keyex suite 0x%04x id %s is NOT a DH donor (5-9/11)' % (suite, rid))
    chk(ids == [1, 1, 2], 'offered suites C027/C023/003C normalize to ids 1,1,2 (got %s)' % ids)
    chk(not (DH_DONOR & set(ids)), 'DH donor ids 5-9/11 unreachable from offered suites')

    # 8) Phase 3 (MAIN UPDATE 16/17): getConnectionState AES128/SHA256 + getPriority advert
    data = bytes(cod2[PI.DATA_START:PI.DATA_START + PI.DATA_SIZE])
    # 2a cipher default now -> AES128-CBC arm 0x5d8f
    chk(struct.unpack('<h', code[0x5cd3:0x5cd5])[0] + 0x5cd3 == 0x5d8f, 'getConnectionState cipher default -> 0x5d8f (AES128-CBC)')
    # 2b MAC arm decode: aload_2; bipush 32; de59; aload_2; ldc 0x322c; de55; aload_2; areturn
    mac = code[0x5eb4:0x5eb4 + 13]
    chk(mac == bytes.fromhex('412420de5941282c32de55411b'), 'MAC arm bytes = SHA256 template')
    chk(mac[1] == 0x24 and mac[2] == 32, 'MAC length = 32 (SHA256)')
    chk(struct.unpack('<H', mac[7:9])[0] == 0x322c, 'MAC arm ldc operand == 0x322c (SHA256 name)')
    chk(mac[9:11] == bytes.fromhex('de55'), 'MAC arm uses de55 (name-driven setDigest, no classref rename)')
    # item4 SHA256 literal at the ldc target: charoff 0x322c in .cod-data holds "SHA256"; header len6 at 0x3228
    chk(data[0x3228:0x322c] == bytes.fromhex('060024d8'), 'SHA256 literal header = len6 + tag24d8 @0x3228')
    chk(data[0x322c:0x3232] == b'SHA256', 'ldc 0x322c resolves to ASCII "SHA256"')
    # item1 getPriority: stub decode enter_narrow; arrayinit(type5,len16,off0x2fc0); areturn; then cc pad
    gp = code[0x625c:0x6294]
    chk(gp[:8] == bytes.fromhex('dd2d05100068321b'), 'getPriority stub = enter_narrow; arrayinit int[4]@0x3268; areturn')
    chk(gp[1] == 0x2d and gp[2] == 0x05 and struct.unpack('<H', gp[3:5])[0] == 0x0010,
        'getPriority arrayinit type5 int, len16')
    chk(struct.unpack('<H', gp[5:7])[0] == 0x3268, 'getPriority arrayinit data offset == 0x3268 (.cod-data, identity; not #4 0x2fc0=live SSL literal)')
    chk(gp[8:] == b'\xcc' * (0x6294 - 0x625c - 8), 'getPriority dead tail cc-padded to 0x6294 (next method 0x629d intact)')
    chk(code[0x629d - 9:0x629d] != b'\xcc' * 9, 'method@0x629d header NOT clobbered (pad stopped at 0x6294)')
    # item1 suite array int[4] {C027,C023,003C,002F} at .cod-data 0x3268 (runtime 0x2fc0)
    arr = struct.unpack('<iiii', data[0x3268:0x3278])
    chk(arr == (0xC027, 0xC023, 0x003C, 0x002F), 'getPriority int[4] == {C027,C023,003C,002F} (got %s)' % (tuple(hex(x) for x in arr),))
    # item3 getPublicKeyAlgorithm unchanged (no patch)
    stock = bytes(PI.COD.read_bytes())[PI.CODE_START:PI.CODE_START + PI.CODE_SIZE]
    chk(code[0x635e:0x6380] == stock[0x635e:0x6380], 'getPublicKeyAlgorithm @0x635e unchanged (item3 no-op)')
    # size-neutral
    chk(len(cod2) == PI.COD_SIZE and PI.CODE_SIZE == 52996 and PI.DATA_SIZE == 31784, 'codeSize/dataSize unchanged')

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
        print('VERDICT: FULL M1 PROFILE VALIDATES OFFLINE (88/88) — size-neutral, prechecked.')
        print('  Pending before hard READY: (1) #4/Main confirm two spec corrections [getPriority arrayinit')
        print('  operand 0x2fc0->0x3268 (.cod identity frame; 0x2fc0 is live "SSL:" literal); cc-pad to 0x6294')
        print('  not 0x629d (next method header)]; (2) device residuals [DigestFactory.getInstance("SHA256")')
        print('  registered; CKE/RSA-id1 routing]; (3) downstream re-sign of the stale 680B signature.')


if __name__ == '__main__':
    main()
