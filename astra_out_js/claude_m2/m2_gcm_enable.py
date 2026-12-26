#!/usr/bin/env python3
"""
m2_gcm_enable.py -- SEPARATE opt-in GCM enablement (Stage B). NOT part of the dormant
candidate code_candidate_v6.bin. Applying this makes 0xC02F / 0xC02B offered in the
ClientHello priority list so the (already byte-final, dormant) GCM record handlers become
reachable. Reversible: revert the data+getPriority patch and M1 CBC is byte-identical again.

MECHANISM (mirrors M1's int[] priority at data 0x378, which getPriority @0x741d reads via
`arrayinit 2d 05 <len16> <off16>`):
  M1 image: getPriority = int[4] @0x378 = {0xC027,0xC023,0x003C,0x002F}, len=0x10, off=0x378.
  0x388 onward holds other live data, so the array cannot grow in place and there is no
  >=24B free gap -> relocate the array to appended data and repoint getPriority to int[6].

PATCHES (applied to the V6 CODE image + the M1 DATA image):
  CODE (getPriority arrayinit, class27 @0x741e):
    0x7420: 10 00 -> 18 00   (array length 16 -> 24 bytes = int[6])
    0x7422: 78 03 -> ac 8f   (data offset 0x0378 -> 0x8FAC, the appended array)
  DATA (append int[6] at end, offset 0x8FAC; old 0x378 int[4] left intact/unreferenced):
    + 18 bytes? no -- 24 bytes: <6 x int32 LE> {C027,C023,003C,002F,C02F,C02B}
  COD-HEADER/REPACK IMPLICATION: data section grows 36780 -> 36804 (+24). The repack
  toolchain (src/tls_patch) must update the module dataSize field and re-sign; both u16
  array offsets stay < 0x10000. No code-size change.

Order = M1 CBC suites first (unchanged), GCM appended last, so Stage B is a strict superset
of M1's offer; device may reorder for GCM preference.
"""
import sys, os, json, struct, hashlib

OPENCODE = '/tmp/opencode'
V6_CODE  = OPENCODE + '/code_candidate_v6.bin'
M1_DATA  = OPENCODE + '/data_patched_cur.bin'
SUITES   = (0x0000C027, 0x0000C023, 0x0000003C, 0x0000002F, 0x0000C02F, 0x0000C02B)

ARRAYINIT_AT = 0x741e          # getPriority: 2d 05 <len16> <off16>
LEN_AT, OFF_AT = 0x7420, 0x7422
OLD_ARR_AT = 0x0378


def build(apply=False):
    code = bytearray(open(V6_CODE, 'rb').read())
    data = bytearray(open(M1_DATA, 'rb').read())
    base_code_sha = hashlib.sha256(code).hexdigest()
    base_data_sha = hashlib.sha256(data).hexdigest()

    # --- prechecks against M1/V6 base ---
    assert code[ARRAYINIT_AT:ARRAYINIT_AT + 6] == bytes.fromhex('2d05100078 03'.replace(' ', '')), \
        f"getPriority arrayinit precheck: {code[ARRAYINIT_AT:ARRAYINIT_AT+6].hex()}"
    assert struct.unpack('<4i', data[OLD_ARR_AT:OLD_ARR_AT + 16]) == (0xC027, 0xC023, 0x3C, 0x2F), \
        "M1 priority int[4] precheck"
    new_off = len(data)                      # append at current end (0x8FAC)
    assert new_off == 0x8FAC, f"unexpected data size {new_off:#x} (expected 0x8FAC)"
    assert new_off + 24 <= 0xFFFF, "appended array offset must stay within u16 arrayinit range"

    patches = [
        {"image": "code", "off": LEN_AT, "orig": "1000", "new": "1800",
         "desc": "getPriority array length 16->24 (int[4]->int[6])"},
        {"image": "code", "off": OFF_AT, "orig": "7803", "new": struct.pack('<H', new_off).hex(),
         "desc": f"getPriority data offset 0x378->{new_off:#06x}"},
        {"image": "data", "off": new_off, "orig": "", "new": struct.pack('<6i', *SUITES).hex(),
         "desc": "appended int[6] priority array {C027,C023,003C,002F,C02F,C02B}"},
    ]

    # --- apply ---
    code[LEN_AT:LEN_AT + 2] = bytes.fromhex("1800")
    code[OFF_AT:OFF_AT + 2] = struct.pack('<H', new_off)
    data += struct.pack('<6i', *SUITES)

    # --- offline verify: getPriority arrayinit now parses to the 6 unsigned suite IDs ---
    assert code[ARRAYINIT_AT] == 0x2d and code[ARRAYINIT_AT + 1] == 0x05, "arrayinit opcode/type"
    ln = code[LEN_AT] | (code[LEN_AT + 1] << 8)
    off = code[OFF_AT] | (code[OFF_AT + 1] << 8)
    got = tuple(x & 0xffffffff for x in struct.unpack('<%di' % (ln // 4), data[off:off + ln]))
    assert ln == 24 and got == SUITES, f"post-patch getPriority parse: len={ln} off={off:#x} got={got}"

    man = {
        "artifact": "M2 GCM opt-in enablement (Stage B) -- NOT in dormant candidate",
        "base_code": os.path.basename(V6_CODE), "base_code_sha256": base_code_sha,
        "base_data": os.path.basename(M1_DATA), "base_data_sha256": base_data_sha,
        "suites_enabled": ["0xC02F TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                           "0xC02B TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
        "patches": patches,
        "data_size_before": len(data) - 24, "data_size_after": len(data),
        "cod_header_note": "repack must set module dataSize += 24 and re-sign (src/tls_patch).",
        "getPriority_parsed": [hex(x) for x in got],
        "out_code": "code_gcm_enabled.bin", "out_data": "data_gcm_enabled.bin",
        "out_code_sha256": hashlib.sha256(code).hexdigest(),
        "out_data_sha256": hashlib.sha256(data).hexdigest(),
        "revert": "undo the 2 code bytes (0x7420,0x7422) and drop the 24 appended data bytes; "
                  "M1 CBC image is then byte-identical.",
    }
    if apply:
        open(OPENCODE + '/code_gcm_enabled.bin', 'wb').write(code)
        open(OPENCODE + '/data_gcm_enabled.bin', 'wb').write(data)
    open(os.path.dirname(__file__) + '/m2_gcm_enable_patch.json', 'w').write(json.dumps(man, indent=2))
    return man


if __name__ == '__main__':
    m = build(apply=('--apply' in sys.argv))
    print("getPriority now offers:", m["getPriority_parsed"])
    print(f"data {m['data_size_before']} -> {m['data_size_after']} (+24)  code_sha {m['out_code_sha256'][:16]}  data_sha {m['out_data_sha256'][:16]}")
    print("OFFLINE VERIFY: arrayinit parses to int[6] incl 0xC02F/0xC02B -> OK")
    print("manifest -> m2_gcm_enable_patch.json" + ("  (images written)" if '--apply' in sys.argv else "  (dry-run; pass --apply to write images)"))
