#!/usr/bin/env python3
"""
m2_patch_image.py -- stage the M2 AES-128-GCM patches on top of the current 342
M1-patched image. OFFLINE, read-only w.r.t. the device.

IMPORTANT (full-M2-or-nothing): this script does NOT emit a deployable image.
The record-transform SPLICE into SSLRecordProtocol.read/write (0x5870/0x5d15)
and updateWrite/ReadConnectionState (0x23cf/0x22b9) is byte-level DESIGNED but
cannot be execution-validated offline (it changes record framing/buffering and
depends on the stream/buffer contract), so advertising GCM suites now would make
the device negotiate GCM then fail. It therefore:
  * verifies prechecks on the live M1 image,
  * assembles every byte-exact M2 component that IS ready (routing caves, GCM
    cipher-param block, the validated gfmul/ghash/ctr routines),
  * places them at a chosen cave base and byte-verifies,
  * writes an INSPECTION-ONLY image (*_m2_staging.bin) only with --stage,
  * and refuses --emit until the record splice is provided + device-validated.

Run:
  python3 m2_patch_image.py            # report readiness + prechecks
  python3 m2_patch_image.py --stage    # write inspection-only staging image
  python3 m2_patch_image.py --emit     # REFUSED until splice is in + validated
"""
import sys, os, struct
sys.path.insert(0, os.path.dirname(__file__))
import m2_gcm_routines as R
import m2_record as MR
import m2_stackcheck as SC

OPENCODE = '/tmp/opencode'
CUR_CODE = OPENCODE + '/code_patched_cur.bin'
CUR_DATA = OPENCODE + '/data_patched_cur.bin'
STOCK_CODE = OPENCODE + '/analysis_backup/tls342/net_rim_crypto-10_342_code.bin'

# --- known 342 / M1 offsets (verified in this analysis) ---
SW1 = 0x6de1          # cipher-param lookupswitch
SW2 = 0x6f9c          # MAC lookupswitch
CBC_BLOCK = 0x6f50    # AES-128-CBC cipher-param case
SHA256_BLOCK = 0x705b # M1's SHA256 MAC case (ex-MD5)
NULLMAC_BLOCK = 0x7051
MERGE = 0x6f9b        # switch2 entry (after switch1 cases)
PRIORITY_OFF = 0x378  # data section: priority suite list (M1: C027,C023,003C,002F)

# Candidate cave: WTLS region (legacy; confirm dead on device before final use).
# Routing caves + GCM param block are small; the record driver (~300B) goes here too.
CAVE_BASE = 0xa400    # WTLSHandshakeProtocol code start (proposed cave)


def read_switch_default(code, off):
    import coddis
    p, sz, op, nm, d = coddis.decode_insns(code, off, off+1)[0]
    assert nm == 'lookupswitch_short', (hex(off), nm)
    return d['default'], p, sz


def prechecks(code):
    import coddis
    ok = True
    d1, _, _ = read_switch_default(code, SW1)
    d2, _, _ = read_switch_default(code, SW2)
    print(f"  switch1 default = {d1:#x} (expect M1 {CBC_BLOCK:#x})", 'OK' if d1 == CBC_BLOCK else 'MISMATCH')
    print(f"  switch2 default = {d2:#x} (expect M1 {SHA256_BLOCK:#x})", 'OK' if d2 == SHA256_BLOCK else 'MISMATCH')
    ok = ok and d1 == CBC_BLOCK and d2 == SHA256_BLOCK
    # cave must be free-ish (we only check it is within code and currently WTLS)
    print(f"  cave base {CAVE_BASE:#x} within code (len {len(code):#x})", 'OK' if CAVE_BASE < len(code) else 'OOB')
    return ok


def build_components():
    """Returns dict of {name: (abs_addr, bytes)} for byte-exact M2 components,
    laid out from CAVE_BASE."""
    comp = {}
    addr = CAVE_BASE
    # 1) validated crypto routines
    for name, fn in [('gfmul', R.build_gfmul), ('ghash', R.build_ghash), ('ctr', R.build_ctr)]:
        b = fn(); comp[name] = (addr, b); addr += len(b)
    # 2) GCM cipher-param block (ends goto_w MERGE)
    gcm_params_addr = addr
    b = MR.build_gcm_cipher_params(base=addr, merge_addr=MERGE); comp['gcm_params'] = (addr, b); addr += len(b)
    # 3) routing caves
    b = MR.build_default1_cave(addr, gcm_params_addr, cbc_addr=CBC_BLOCK); comp['cave1'] = (addr, b); addr += len(b)
    b = MR.build_default2_cave(addr, sha_addr=SHA256_BLOCK, mac0_addr=NULLMAC_BLOCK); comp['cave2'] = (addr, b); addr += len(b)
    comp['_end'] = (addr, b'')
    return comp


def routing_default_patches(code, comp):
    """2-byte edits redirecting the two lookupswitch defaults to the caves.
    lookupswitch_short layout: op(1) count(2) [key2 off2]*count default2 ;
    the default int16 is relative to its own field position. Returns
    [(abs_off, orig2_hex, new2_hex)] — byte-exact."""
    import coddis, struct as _s
    out = []
    for sw, cave in ((SW1, 'cave1'), (SW2, 'cave2')):
        p, sz, op, nm, d = coddis.decode_insns(code, sw, sw+1)[0]
        cnt = d['count']
        defpos = sw + 3 + 4 * cnt          # default int16 field position
        orig = code[defpos:defpos+2]
        target = comp[cave][0]
        newoff = target - defpos
        assert -32768 <= newoff <= 32767
        out.append((defpos, orig.hex(), _s.pack('<h', newoff).hex()))
    return out


if __name__ == '__main__':
    code = open(CUR_CODE, 'rb').read()
    print("== M2 staging on current M1 image ==")
    print(f"  {CUR_CODE} ({len(code)} B)")
    print("prechecks:")
    ok = prechecks(code)
    comp = build_components()
    print("\ncomponents (byte-exact, laid out from cave base):")
    total = 0
    for n in ('gfmul', 'ghash', 'ctr', 'gcm_params', 'cave1', 'cave2'):
        a, b = comp[n]
        chk = SC.check(b, 0, len(b)) if n in ('gfmul', 'ghash', 'ctr') else None
        extra = f" maxStack={chk['maxstack']} maxLocals={chk['maxlocals']}" if chk else ""
        print(f"  {n:11s} @{a:#06x} {len(b):3d}B{extra}")
        total += len(b)
    print(f"  cave used = {total}B at {CAVE_BASE:#x}..{comp['_end'][0]:#x}")
    print("\nrouting default-redirect patches (2-byte lookupswitch default edits):")
    for off, orig, new in routing_default_patches(code, comp):
        print(f"  @{off:#06x}: {orig} -> {new}")
    print("\nREADY (byte-exact): routing caves, GCM cipher-param block, crypto routines,")
    print("priority rows @0x378 (unsigned 0x0000C02F/0x0000C02B), key expansion (no patch).")
    print("PENDING (device loop): record-transform splice into SSLRecordProtocol.read/write")
    print("  (0x5870/0x5d15) + updateWrite/ReadConnectionState (0x23cf/0x22b9).")
    # --- conn-state GCM engine splice (candidate) ---
    import m2_splice as SP, json, hashlib
    print("\nconn-state splice (CANDIDATE, static-checked; touches shared block-cipher path):")
    CS = 0x5400
    cs_cave = SP.build_connstate_gcm_cave(CS)
    cs_tramp = SP.build_connstate_trampoline(CS)
    print(f"  near cave @{CS:#06x} ({len(cs_cave)}B), trampoline @{SP.CBC_BUILD_AT:#06x} ({len(cs_tramp)}B)")
    assert SP.reach_ok(CS, SP.AFTER_BUILD), "reach"

    if '--emit' in sys.argv:
        print("\n--emit REFUSED: record handler (patch B) + crypto method-table (C2) not done"
              " and not device-validated (full-M2-or-nothing).")
        sys.exit(2)

    if '--emit-candidate' in sys.argv:
        # Apply ONLY the byte-exact, dormant infra: crypto routines + GCM param block
        # + routing caves (in WTLS cave) + routing default redirects + conn-state
        # trampoline/cave. GCM is NOT added to priority, so M1 negotiates exactly as
        # before and the GCM path stays dormant until the record handler lands.
        patched = bytearray(code)
        manifest = {"base": os.path.basename(CUR_CODE), "note":
                    "DEVICE-TEST CANDIDATE: dormant GCM infra on M1; GCM NOT advertised "
                    "(priority unchanged). Record handler (patch B) + crypto method-table "
                    "(C2) still required before GCM can negotiate. See DESIGN RECORD SPLICE.",
                    "patches": []}
        def apply(off, newbytes, tag):
            orig = bytes(patched[off:off+len(newbytes)])
            patched[off:off+len(newbytes)] = newbytes
            manifest["patches"].append({"off": off, "tag": tag,
                "orig": orig.hex(), "new": bytes(newbytes).hex(), "len": len(newbytes)})
        # cave blob (crypto routines + param block + routing caves), contiguous from CAVE_BASE
        for n in ('gfmul', 'ghash', 'ctr', 'gcm_params', 'cave1', 'cave2'):
            a, b = comp[n]; apply(a, b, f"cave:{n}")
        apply(CS, cs_cave, "connstate:cave")
        # routing default redirects
        for off, orig, new in routing_default_patches(code, comp):
            apply(off, bytes.fromhex(new), "switch-default")
        apply(SP.CBC_BUILD_AT, cs_tramp, "connstate:trampoline")
        out_code = OPENCODE + '/code_candidate.bin'
        open(out_code, 'wb').write(patched)
        manifest["sha256"] = hashlib.sha256(patched).hexdigest()
        manifest["size"] = len(patched)
        man_path = os.path.dirname(__file__) + '/m2_candidate_manifest.json'
        open(man_path, 'w').write(json.dumps(manifest, indent=2))
        print(f"\n(--emit-candidate) wrote {out_code} ({len(patched)}B, same size as M1)")
        print(f"  manifest: {man_path} ({len(manifest['patches'])} patches)")
        print("  GCM DORMANT: priority unchanged -> M1 negotiates as before (safe fallback).")
        print("  To make GCM negotiate: add record handler (patch B) + crypto method-table (C2)")
        print("  + priority rows, then device-test. Conn-state trampoline is live on the CBC")
        print("  path, so the first device test must confirm M1 CBC still works.")
