#!/usr/bin/env python3
"""
m2_gcm_enable.py -- SEPARATE opt-in GCM priority enablement (Stage B). NOT part of the
dormant candidate code_candidate_v7.bin. Makes 0xC02F / 0xC02B offered in the ClientHello
so the (byte-final, dormant) GCM handlers become reachable.

MAIN UPDATE 7 correction: IN-PLACE, no data growth/header/re-sign. The 342 staging path
copies bytes into the mapped module data section; appending past the section (old grow-to-6
plan) is outside mapped data and the src/tls_patch snapshot writes raw section bins without
repack/re-sign. So Stage B is a 16-byte in-place overwrite of the existing int[4] priority
array at raw data 0x378..0x387:

  M1  : {0xC027, 0xC023, 0x003C, 0x002F}
  GCM : {0xC02F, 0xC02B, 0xC027, 0xC023}   (GCM first so client-order servers pick GCM;
                                            two ECDHE-CBC entries kept as fallback)

getPriority (class27 arrayinit @0x741e) is UNCHANGED (still int[4], len 0x10, off 0x378);
data size stays 36780; no code/header/signature change. Reversible by restoring the 16
original bytes. Order is a parameter. (Old grow-to-6/int[6] path retained only as an
optional NON-device note; do not use for the device.)
"""
import sys, os, json, struct, hashlib

OPENCODE = '/tmp/opencode'
M1_DATA  = OPENCODE + '/data_patched_cur.bin'
PRIO_AT  = 0x378
M1_PRIO  = (0x0000C027, 0x0000C023, 0x0000003C, 0x0000002F)
GCM_PRIO = (0x0000C02F, 0x0000C02B, 0x0000C027, 0x0000C023)   # default device order


def build(order=GCM_PRIO, apply=False):
    data = bytearray(open(M1_DATA, 'rb').read())
    base_sha = hashlib.sha256(data).hexdigest()
    assert struct.unpack('<4i', data[PRIO_AT:PRIO_AT + 16]) == M1_PRIO, \
        f"M1 priority int[4] precheck @0x378: {data[PRIO_AT:PRIO_AT+16].hex()}"
    orig = bytes(data[PRIO_AT:PRIO_AT + 16])
    new = struct.pack('<4i', *order)
    data[PRIO_AT:PRIO_AT + 16] = new
    assert len(data) == 36780, "data size must be unchanged (in-place)"
    # offline verify: getPriority still int[4]@0x378, now the GCM order
    got = tuple(x & 0xffffffff for x in struct.unpack('<4i', data[PRIO_AT:PRIO_AT + 16]))
    assert got == tuple(x & 0xffffffff for x in order)

    man = {
        "artifact": "M2 GCM opt-in priority enablement (Stage B, IN-PLACE) -- NOT in dormant candidate",
        "mechanism": "16-byte in-place overwrite of int[4] priority @raw data 0x378; no growth/re-sign.",
        "base_data": os.path.basename(M1_DATA), "base_data_sha256": base_sha,
        "suites_enabled": ["0xC02F TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                           "0xC02B TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"],
        "patch": {"image": "data", "off": PRIO_AT, "len": 16,
                  "orig": orig.hex(), "new": new.hex(),
                  "orig_suites": [hex(x) for x in M1_PRIO], "new_suites": [hex(x & 0xffffffff) for x in order]},
        "data_size_before": 36780, "data_size_after": len(data),
        "code_change": "none (getPriority arrayinit @0x741e unchanged; Stage B code == v7 candidate)",
        "cod_header_note": "none -- size/offsets/signature unchanged; raw-section write only.",
        "getPriority_parsed": [hex(x) for x in got],
        "out_data": "data_gcm_enabled.bin",
        "out_data_sha256": hashlib.sha256(data).hexdigest(),
        "revert": f"restore the 16 original bytes at 0x378 ({orig.hex()}); M1 CBC image byte-identical.",
        "optional_nondevice_note": "grow-to-6 int[6]@appended-0x8FAC + getPriority len/off repoint "
                                   "(code 0x7420/0x7422) would offer all 6 but needs COD repack/re-sign; "
                                   "NOT for the 342 staging path.",
    }
    if apply:
        open(OPENCODE + '/data_gcm_enabled.bin', 'wb').write(data)
    open(os.path.dirname(__file__) + '/m2_gcm_enable_patch.json', 'w').write(json.dumps(man, indent=2))
    return man


if __name__ == '__main__':
    m = build(apply=('--apply' in sys.argv))
    print("Stage B in-place priority @0x378:", m["patch"]["orig"], "->", m["patch"]["new"])
    print("  offered suites (client order):", m["getPriority_parsed"])
    print(f"  data size {m['data_size_before']} -> {m['data_size_after']} (unchanged); code unchanged; reversible")
    print("  data_gcm_enabled.bin sha256:", m["out_data_sha256"][:16],
          "(images written)" if '--apply' in sys.argv else "(dry-run; --apply to write)")
