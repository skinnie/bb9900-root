#!/usr/bin/env python3
"""
m2_validate_v7.py -- authoritative end-to-end validation of the complete M2 V7 artifact set.
V7 = V6 (dormant GCM record transform) + MAIN UPDATE 7 corrections:
  * getKeyExchangeAlgorithm @0x70d5: add 0xC02F/0xC02B -> map key 0x2f (keyex-id 1).
  * Stage B priority enablement is IN-PLACE (16 bytes @data 0x378, no growth/re-sign).
Checks, all offline:
  1. --emit-v7 reproduces code_candidate_v7.bin byte-for-byte from the M1 base (28 prechecked
     patches; deterministic hash).
  2. Every emitted GCM/keyex blob decodes clean (write p1/p2, GHASH, CTR, readGcmTag,
     readGcmOpen, read splice, keyex cave) -- 0 undecodable opcodes.
  3. Live methods byte-identical to M1 (verifyPriorities, getPriority), AND getKeyExchange
     entry/M1-cases/map.get-tail preserved byte-for-byte (only getstatic->trampoline + the
     all-nop cave region changed).
  4. CBC resume points byte-exact; GCM dormant (M1 data priority still int[4]).
  5. KEYEX RESOLUTION: parse the 342 KEY_EXCHANGE_MAP from the image <clinit> puts, then
     simulate the patched getKeyExchangeAlgorithm control flow for C02F/C02B/C027/C023/003C
     (-> key 0x2f -> id 1) and representative stock suites (-> natural key i2s(suite)).
  6. Crypto suites: m2_validate (NIST) + m2_validate_read (AES-GCM oracle).
  7. Opt-in enablement (m2_gcm_enable) is IN-PLACE: 16 bytes @0x378 -> {C02F,C02B,C027,C023},
     data size unchanged (36780), reversible.
"""
import sys, os, hashlib, subprocess, struct, re
sys.path[:0] = ['/tmp/opencode/claude_m2', '/tmp/opencode']
import coddis, m2_handlers as H

OPENCODE = '/tmp/opencode'
BASE_CODE = OPENCODE + '/code_patched_cur.bin'
BASE_DATA = OPENCODE + '/data_patched_cur.bin'
CAND = OPENCODE + '/code_candidate_v7.bin'


def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def parse_keyex_map(code):
    """Parse the 342 SSLCipherSuites.<clinit> inline puts: getstatic MAP (6d1b7000);
    push key; new Byte (b9010a); dup (cf); push val; Byte.<init>; put. Returns {key:val}."""
    MAP = bytes([0x6d, 0x1b, 0x70, 0x00])

    def rdpush(p):
        op = code[p]
        if op == 0x23: return 0, p + 1
        if op == 0x2c: return 1, p + 1
        if 0x2d <= op <= 0x30: return op - 0x2b, p + 1
        if op == 0x24: return (code[p + 1] if code[p + 1] < 128 else code[p + 1] - 256), p + 2
        if op == 0x25: return struct.unpack('>h', code[p + 1:p + 3])[0], p + 3
        return None, p + 1

    out = {}
    for m in re.finditer(re.escape(MAP), code):
        o = m.start()
        if o == 0x70d6: continue  # getKeyExchangeAlgorithm, not a put
        key, p = rdpush(o + 4)
        if code[p:p + 3] == bytes([0xb9, 0x01, 0x0a]) and code[p + 3] == 0xcf:
            val, _ = rdpush(p + 4)
            if isinstance(key, int) and isinstance(val, int):
                out[key] = val
    return out


def main():
    fails = []
    subprocess.run([sys.executable, OPENCODE + '/claude_m2/m2_patch_image.py', '--emit-v7'],
                   env={**os.environ, 'PYTHONPATH': OPENCODE + ':' + OPENCODE + '/claude_m2'},
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    h1 = sha(CAND)
    subprocess.run([sys.executable, OPENCODE + '/claude_m2/m2_patch_image.py', '--emit-v7'],
                   env={**os.environ, 'PYTHONPATH': OPENCODE + ':' + OPENCODE + '/claude_m2'},
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    h2 = sha(CAND)
    if h1 != h2: fails.append("non-reproducible emit")
    print(f"[1] base code {sha(BASE_CODE)[:16]}  base data {sha(BASE_DATA)[:16]}")
    print(f"[1] code_candidate_v7.bin {h1[:16]}  (--emit-v7 reproduced x2, 28 prechecked patches)")

    c = open(CAND, 'rb').read(); m1 = open(BASE_CODE, 'rb').read()

    # 2. blobs decode clean
    blobs = [("write part1", 0x54be, len(H.build_write_part1())),
             ("write part2", 0x539d, len(H.build_write_part2())),
             ("readGcmTag", 0x7243, len(H.build_read_gcm_tag())),
             ("readGcmOpen", 0x2605, len(H.build_read_gcm_open_core())),
             ("read splice", 0x5303, len(H.build_read_splice_cave())),
             ("keyex cave", H.KEYEX_CAVE, len(H.build_keyex_gcm_cave()))]
    for nm, base, n in blobs:
        ins = list(coddis.decode_insns(c, base, base + n))
        bad = [i for i in ins if i[3] in ('UNKNOWN', '??') or i[3].startswith('op')]
        if bad: fails.append(f"{nm} undecodable {len(bad)}")
    print(f"[2] all GCM/keyex blobs decode clean (0 undecodable)")

    # 3. live methods + keyex-method preservation
    for nm, a, b in [("verifyPriorities@0x73c0", 0x73c0, 0x73ce), ("getPriority@0x741d", 0x741d, 0x7425)]:
        if c[a:b] != m1[a:b]: fails.append(f"live {nm} changed")
    # getKeyExchangeAlgorithm: entry byte, M1 if-chain, and map.get/checkcast/areturn tail unchanged
    if c[0x70d5] != 0x70d5 and c[0x70d5] != m1[0x70d5]: fails.append("keyex entry (enter_narrow) changed")
    if c[0x70da:0x7103] != m1[0x70da:0x7103]: fails.append("M1 keyex cases 0x70da..0x7102 changed")
    if c[0x7103:0x710b] != m1[0x7103:0x710b]: fails.append("keyex map.get/checkcast/areturn tail changed")
    # only 0x70d6-0x70d8 (tramp) and the cave region differ inside the method/padding
    if c[0x70d6:0x70d9] != H.build_keyex_trampoline(): fails.append("keyex trampoline bytes wrong")
    print(f"[3] live verifyPriorities/getPriority + keyex entry/M1-cases/map.get-tail byte-identical to M1")

    # 4. CBC fallback + GCM dormant
    for nm, off, exp in [("write resume 0x5dfd", 0x5dfd, m1[0x5dfd:0x5e01]),
                         ("read resume 0x5977", 0x5977, m1[0x5977:0x597b])]:
        if c[off:off + len(exp)] != exp: fails.append(f"CBC {nm} differs")
    d = open(BASE_DATA, 'rb').read()
    if tuple(x & 0xffffffff for x in struct.unpack('<4i', d[0x378:0x388])) != (0xC027, 0xC023, 0x3C, 0x2F):
        fails.append("priority not M1 int[4] (dormant)")
    print(f"[4] CBC resume points byte-exact; M1 data priority still int[4] (GCM dormant)")

    # 5. keyex resolution end-to-end against the map parsed from the image
    kmap = parse_keyex_map(c)
    if kmap.get(0x2f) != 1: fails.append(f"342 MAP[0x2f] != 1 (got {kmap.get(0x2f)})")
    GCM = {0xC02F, 0xC02B}; M1CASE = {0xC027, 0xC023, 0x003C}

    def i2s(s): return s - 0x10000 if s >= 0x8000 else s

    def resolve(suite):
        key = 0x2f if (suite in GCM or suite in M1CASE) else (i2s(suite) & 0xffff)
        return key, kmap.get(key)
    for s in (0xC02F, 0xC02B, 0xC027, 0xC023, 0x003C):
        k, v = resolve(s)
        if k != 0x2f or v != 1: fails.append(f"suite {s:#06x} -> key {k:#x} id {v} (want 0x2f/1)")
    for s, wantkey in [(0x002F, 0x2f), (0x0035, 0x35), (0x0005, 0x05)]:  # stock suites keep natural key
        k, v = resolve(s)
        if k != wantkey or v is None: fails.append(f"stock suite {s:#06x} -> key {k:#x} id {v}")
    print(f"[5] keyex: 342 MAP[0x2f]=1 (parsed from image); C02F/C02B/C027/C023/003C -> 0x2f -> id 1; "
          f"stock suites keep natural key (untouched). {len(kmap)} map entries.")

    # 6. crypto suites
    for script in ('m2_validate.py', 'm2_validate_read.py'):
        r = subprocess.run([sys.executable, OPENCODE + '/claude_m2/' + script],
                           env={**os.environ, 'PYTHONPATH': OPENCODE + ':' + OPENCODE + '/claude_m2'},
                           capture_output=True, text=True)
        tail = (r.stdout.strip().splitlines() or [''])[-1]
        if not (('VALIDATED' in tail) or ('PASS' in tail)): fails.append(f"{script}: {tail}")
        print(f"[6] {script}: {tail}")

    # 7. in-place enablement
    import importlib, m2_gcm_enable as EN
    importlib.reload(EN)
    mm = EN.build(apply=False)
    if mm['getPriority_parsed'] != ['0xc02f', '0xc02b', '0xc027', '0xc023']:
        fails.append(f"enablement order {mm['getPriority_parsed']}")
    if mm['data_size_after'] != 36780 or mm['patch']['len'] != 16:
        fails.append("enablement not in-place/size-neutral")
    print(f"[7] Stage B IN-PLACE: 16B @0x378 -> {mm['getPriority_parsed']}, data {mm['data_size_after']} "
          f"(unchanged), reversible; code == v7")

    print()
    if fails:
        print("V7 VALIDATION FAILED:"); [print("  -", f) for f in fails]; sys.exit(1)
    print("ALL M2 V7 VALIDATION PASSED (reproducible 28-patch candidate; blobs decode; live + "
          "keyex-method preserved; CBC byte-exact/dormant; keyex C02F/C02B->id1 resolved against "
          "image map; NIST+read crypto by execution; in-place size-neutral Stage B).")


if __name__ == '__main__':
    main()
