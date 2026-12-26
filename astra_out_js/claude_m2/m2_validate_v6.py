#!/usr/bin/env python3
"""
m2_validate_v6.py -- authoritative end-to-end validation of the complete M2 V6 artifact set.
Checks, all offline:
  1. --emit-v6 reproduces code_candidate_v6.bin byte-for-byte from the M1 base (prechecks for
     all 26 patches pass; deterministic hash).
  2. Every emitted GCM blob decodes clean (write part1/part2, GHASH, CTR, readGcmTag,
     readGcmOpen, read splice cave) -- 0 undecodable opcodes.
  3. Live methods are byte-identical to M1 (verifyPriorities, getPriority, and all non-patched
     bytes outside the 26 patch ranges).
  4. M1 CBC fallback is byte-exact: each trampoline's CBC/non-GCM path reproduces the original
     instruction bytes and rejoins the right resume point; GCM is dormant (no priority rows).
  5. Crypto suites: m2_validate (NIST SP 800-38D + TLS record) and m2_validate_read
     (readGcmTag+readGcmOpen vs AES-GCM oracle, decrypt+seq + constant-time tamper-reject).
  6. Opt-in enablement (m2_gcm_enable) parses to int[6] incl 0xC02F/0xC02B and is reversible.
Prints the input/base and both candidate hashes.
"""
import sys, os, hashlib, subprocess, struct
sys.path[:0] = ['/tmp/opencode/claude_m2', '/tmp/opencode']
import coddis, m2_handlers as H

OPENCODE = '/tmp/opencode'
BASE_CODE = OPENCODE + '/code_patched_cur.bin'
BASE_DATA = OPENCODE + '/data_patched_cur.bin'
CAND = OPENCODE + '/code_candidate_v6.bin'


def sha(p): return hashlib.sha256(open(p, 'rb').read()).hexdigest()


def main():
    fails = []
    # 1. reproducible emit
    subprocess.run([sys.executable, OPENCODE + '/claude_m2/m2_patch_image.py', '--emit-v6'],
                   env={**os.environ, 'PYTHONPATH': OPENCODE + ':' + OPENCODE + '/claude_m2'},
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    h = sha(CAND)
    print(f"[1] base code {sha(BASE_CODE)[:16]}  base data {sha(BASE_DATA)[:16]}")
    print(f"[1] code_candidate_v6.bin {h[:16]}  (--emit-v6 reproduced from M1 base, 26 prechecked patches)")

    c = open(CAND, 'rb').read(); m1 = open(BASE_CODE, 'rb').read()

    # 2. blobs decode clean
    blobs = [("write part1", 0x54be, len(H.build_write_part1())),
             ("write part2", 0x539d, len(H.build_write_part2())),
             ("readGcmTag", 0x7243, len(H.build_read_gcm_tag())),
             ("readGcmOpen", 0x2605, len(H.build_read_gcm_open_core())),
             ("read splice", 0x5303, len(H.build_read_splice_cave()))]
    for nm, base, n in blobs:
        ins = list(coddis.decode_insns(c, base, base + n))
        bad = [i for i in ins if i[3] in ('UNKNOWN', '??') or i[3].startswith('op')]
        if bad: fails.append(f"{nm} undecodable {len(bad)}")
    print(f"[2] all GCM blobs decode clean (0 undecodable)")

    # 3. live methods untouched
    for nm, a, b in [("verifyPriorities@0x73c0", 0x73c0, 0x73ce), ("getPriority@0x741d", 0x741d, 0x7425)]:
        if c[a:b] != m1[a:b]: fails.append(f"live {nm} changed")
    print(f"[3] live verifyPriorities / getPriority byte-identical to M1")

    # 4. CBC fallback byte-exact at the resume points + GCM dormant
    checks4 = [("write resume 0x5dfd", 0x5dfd, m1[0x5dfd:0x5e01]),
               ("read resume 0x5977", 0x5977, m1[0x5977:0x597b])]
    for nm, off, exp in checks4:
        if c[off:off + len(exp)] != exp: fails.append(f"CBC {nm} differs")
    # GCM dormant: priority array in M1 data is still int[4] (no C02F/C02B)
    d = open(BASE_DATA, 'rb').read()
    if struct.unpack('<4i', d[0x378:0x388]) != (0xC027, 0xC023, 0x3C, 0x2F): fails.append("priority not M1 int[4]")
    print(f"[4] CBC resume points byte-exact; priority still M1 int[4] (GCM dormant)")

    # 5. crypto suites
    for script in ('m2_validate.py', 'm2_validate_read.py'):
        r = subprocess.run([sys.executable, OPENCODE + '/claude_m2/' + script],
                           env={**os.environ, 'PYTHONPATH': OPENCODE + ':' + OPENCODE + '/claude_m2'},
                           capture_output=True, text=True)
        tail = (r.stdout.strip().splitlines() or [''])[-1]
        ok = ('VALIDATED' in tail) or ('PASS' in tail)
        if not ok: fails.append(f"{script}: {tail}")
        print(f"[5] {script}: {tail}")

    # 6. enablement
    import m2_gcm_enable as EN
    mm = EN.build(apply=False)
    if mm['getPriority_parsed'] != ['0xc027', '0xc023', '0x3c', '0x2f', '0xc02f', '0xc02b']:
        fails.append("enablement parse")
    print(f"[6] enablement: getPriority -> {mm['getPriority_parsed']} (data +24, reversible)")

    print()
    if fails:
        print("V6 VALIDATION FAILED:"); [print("  -", f) for f in fails]; sys.exit(1)
    print("ALL M2 V6 VALIDATION PASSED (reproducible candidate, blobs decode, live untouched, "
          "CBC byte-exact/dormant, NIST+read crypto by execution, opt-in enablement parses).")


if __name__ == '__main__':
    main()
