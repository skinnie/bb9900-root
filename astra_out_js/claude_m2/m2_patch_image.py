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

# V2 CAVE PLACEMENT (page-aware). goto_w is relative and pages (0x1000, origins
# 0x*e70) load at independent runtime bases, so a cave must be in the SAME MAPPED
# page as the instruction that jumps to it. V1's 0xa400 (unmapped page 0x9e70) and
# 0x5400 (live checkForDH) are REJECTED.
#
# ROUTING caves are reached by goto_w from the switch defaults (0x6e94/0x704f, P7),
# so they go in P7 dead case-bodies: switch1 keys for NULL/RC4/DES/3DES suites
# (0,1,2,3,4,5,8,9,0xa,... never offered by this client) occupy 0x6e96..0x6f50 =
# ~186B of dead code, all in P7. Base 0x6e96.
ROUTING_CAVE = 0x6e96     # P7 dead case-bodies (NULL/RC4/DES cases), 186B available
CAVE_BASE = ROUTING_CAVE  # back-compat name used below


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
    """Returns {name: (abs_addr, bytes)} for the P7 ROUTING caves only (byte-safe,
    dormant). Crypto routines and connstate/record caves are NOT placed here in V2 —
    they need P2/P5 dead-space resolution + C2 callability (see build_report())."""
    comp = {}
    addr = ROUTING_CAVE
    gcm_params_addr = addr
    b = MR.build_gcm_cipher_params(base=addr, merge_addr=MERGE); comp['gcm_params'] = (addr, b); addr += len(b)
    b = MR.build_default1_cave(addr, gcm_params_addr, cbc_addr=CBC_BLOCK); comp['cave1'] = (addr, b); addr += len(b)
    b = MR.build_default2_cave(addr, sha_addr=SHA256_BLOCK, mac0_addr=NULLMAC_BLOCK); comp['cave2'] = (addr, b); addr += len(b)
    comp['_end'] = (addr, b'')
    assert addr <= 0x6f50, "routing caves overflow P7 dead case-bodies (0x6e96..0x6f50)"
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
    V10 = ('--emit-v10' in sys.argv)
    V9 = ('--emit-v9' in sys.argv) or V10
    V8 = ('--emit-v8' in sys.argv) or V9
    print("== M2 staging on current M1 image ==")
    print(f"  {CUR_CODE} ({len(code)} B)")
    print("prechecks:")
    ok = prechecks(code)
    import m2_splice as SP, json, hashlib
    comp = build_components()
    print("\nROUTING caves (P7 dead case-bodies 0x6e96..0x6f50, all in-page with switch defaults):")
    total = 0
    for n in ('gcm_params', 'cave1', 'cave2'):
        a, b = comp[n]
        print(f"  {n:11s} @{a:#06x} {len(b):3d}B  page={SP.page_of(a):#x}")
        total += len(b)
    print(f"  routing cave used = {total}B at {ROUTING_CAVE:#x}..{comp['_end'][0]:#x} (<=0x6f50)")
    print("\nrouting default-redirect patches (2-byte lookupswitch default edits, P7):")
    rdp = routing_default_patches(code, comp)
    for off, orig, new in rdp:
        print(f"  @{off:#06x}: {orig} -> {new}  (page {SP.page_of(off):#x}, in-page={SP.same_page(off, comp['cave1'][0])})")

    print("\nV3 STATUS by component (--emit-v3):")
    print("  [done/byte-exact] routing caves -> P7 (0x6e96); conn-state GCM engine caves -> P2")
    print("                    (0x2701) + trampolines @0x23ef/0x22d9; verifyCert caller-skip @0x3573;")
    print("                    M1 checkCipherSuite cave relocated 0x5140->0x52c0 (+tramp @0x548f).")
    print("  [PENDING device]  crypto method @0x5130 (repurposed verifyCert) + record handlers")
    print("                    @0x539d (read) / @0x54be (write) + their header patches + priority.")

    if '--emit' in sys.argv:
        print("\n--emit REFUSED: full M2 incomplete (connstate/handlers/C2) and not device-validated.")
        sys.exit(2)

    if '--emit-candidate' in sys.argv:
        # V2: emit ONLY the byte-safe, DORMANT P7 routing infra (caves + switch
        # defaults). GCM is NOT advertised (priority unchanged) AND no GCM suite can
        # be selected, so these caves are never reached -> M1 behaves identically.
        # The connstate trampoline (touches the live CBC path) and crypto/handlers
        # are NOT emitted until their caves/C2 are resolved (V1's 0x5400/0xa400 were
        # unsafe: live code / unmapped page).
        patched = bytearray(code)
        manifest = {"base": os.path.basename(CUR_CODE),
                    "note": ("V2 DORMANT ROUTING ONLY. P7 caves + switch defaults; GCM not "
                             "advertised and unreachable -> identical to M1. Connstate/record "
                             "handlers/crypto NOT included (pending P2 cave, P5 budget, C2, B2). "
                             "V1 image was UNSAFE (0x5400 live checkForDH; 0xa400 unmapped page)."),
                    "page_tokens": SP.PAGE_ORIGINS,
                    "patches": []}
        def apply(off, newbytes, tag):
            org = SP.page_of(off)
            assert org is not None, f"patch @{off:#x} in UNMAPPED page"
            orig = bytes(patched[off:off+len(newbytes)])
            patched[off:off+len(newbytes)] = newbytes
            manifest["patches"].append({"off": off, "tag": tag, "page_origin": org,
                "page_token": SP.PAGE_ORIGINS[org], "orig": orig.hex(),
                "new": bytes(newbytes).hex(), "len": len(newbytes)})
        for n in ('gcm_params', 'cave1', 'cave2'):
            a, b = comp[n]; apply(a, b, f"routing:{n}")
        for off, orig, new in rdp:
            apply(off, bytes.fromhex(new), "switch-default")
        out_code = OPENCODE + '/code_candidate_v2.bin'
        open(out_code, 'wb').write(patched)
        manifest["sha256"] = hashlib.sha256(patched).hexdigest()
        manifest["size"] = len(patched)
        man_path = os.path.dirname(__file__) + '/m2_candidate_manifest.json'
        open(man_path, 'w').write(json.dumps(manifest, indent=2))
        print(f"\n(--emit-candidate) wrote {out_code} ({len(patched)}B) — DORMANT, == M1 behavior")
        print(f"  manifest: {man_path} ({len(manifest['patches'])} patches, all in P7)")
        print("  Safe to stage: GCM unreachable (not in priority). Confirms M1 still works and")
        print("  that P7 cave bytes land correctly, without touching the live CBC/record path.")

    if any(f in sys.argv for f in ('--emit-v3', '--emit-v4', '--emit-v5', '--emit-v6', '--emit-v7', '--emit-v8', '--emit-v9', '--emit-v10')):
        # V3 candidate: routing (P7) + corrected conn-state caves (P2) + trampolines +
        # verifyCert caller-skip + M1 checkCipherSuite cave relocation. GCM still DORMANT
        # (no priority). Conn-state trampolines at 0x23ef/0x22d9 are live but fall back to
        # the exact original path for non-GCM (getIVSize!=4), so M1 CBC must still pass.
        import m2_splice_v3 as V3, json, hashlib, struct as _st
        patched = bytearray(code)
        man = {"base": os.path.basename(CUR_CODE),
               "base_code_sha256": hashlib.sha256(bytes(code)).hexdigest(),
               "note": ("V3 DEVICE-TEST CANDIDATE: P7 routing + P2 conn-state GCM engine caves "
                        "+ trampolines + verifyCert caller-skip + M1 checkCipherSuite cave "
                        "relocation. GCM NOT advertised (dormant); conn-state falls back to CBC "
                        "for non-GCM. Record handlers + crypto method NOT included yet (pending). "
                        "Corrections: write site 0x23ef (not 0x23f0)."),
               "page_tokens": SP.PAGE_ORIGINS, "patches": []}
        def put(off, nb, tag, expect=None):
            org = SP.page_of(off)
            assert org is not None, f"{tag}@{off:#x} unmapped"
            cur = bytes(patched[off:off+len(nb)])
            if expect is not None:
                assert cur == expect, f"precheck {tag}@{off:#x}: {cur.hex()} != {expect.hex()}"
            patched[off:off+len(nb)] = nb
            man["patches"].append({"off": off, "tag": tag, "page_token": SP.PAGE_ORIGINS[org],
                                   "orig": cur.hex(), "new": bytes(nb).hex(), "len": len(nb)})
        # routing (P7)
        for n in ('gcm_params', 'cave1', 'cave2'):
            a, b = comp[n]; put(a, b, f"routing:{n}")
        for off, orig, new in rdp:
            put(off, bytes.fromhex(new), "switch-default", expect=bytes.fromhex(orig))
        # conn-state caves (P2) + trampolines
        wc = V3.build_write_cave(V3.P2_CAVE)
        rc = V3.build_read_cave(V3.P2_CAVE + len(wc))
        put(V3.P2_CAVE, wc, "connstate:write-cave")
        put(V3.P2_CAVE + len(wc), rc, "connstate:read-cave")
        put(V3.WSITE, V3.build_trampoline(V3.P2_CAVE, V3.WSITE), "connstate:write-tramp",
            expect=bytes([0x40, 0xde, 0x10]))
        put(V3.RSITE, V3.build_trampoline(V3.P2_CAVE + len(wc), V3.RSITE), "connstate:read-tramp",
            expect=bytes([0x40, 0xde, 0x10]))
        # verifyCert caller skip (frees the crypto method entry)
        put(V3.VERIFYCERT_CALLER, V3.CALLER_SKIP, "verifyCert-caller-skip",
            expect=bytes([0x07, 0x12, 0x30, 0x51]))
        # M1 checkCipherSuite cave relocation; v8 packs P5 cluster with cave at 0x5463
        ccs_at = 0x5463 if V8 else V3.M1_CAVE_NEW
        ccs_tramp = (bytes([0x0e, 0xa2]) + _st.pack('<h', ccs_at - 0x5491)) if V8 else V3.CCS_TRAMPOLINE_NEW
        put(ccs_at, code[V3.M1_CAVE_OLD:V3.M1_CAVE_OLD+25], "ccs-cave-reloc")
        put(V3.CCS_TRAMPOLINE_AT, ccs_tramp, "ccs-trampoline",
            expect=bytes([0x0e, 0xa2, 0xaf, 0xfc]))
        ver = 'v3'
        if any(f in sys.argv for f in ('--emit-v4', '--emit-v5', '--emit-v6', '--emit-v7', '--emit-v8', '--emit-v9', '--emit-v10')):
            # V4 addition: repurpose verifyCert @0x5130 as the GHASH crypto method
            # (3-arg/void, matches proto=0x5fd7). Header patch + body. Dormant: the
            # caller is already skipped and no handler/GCM-suite calls it yet.
            import m2_gcm_routines as R
            import struct as _st
            gh = R.build_ghash_method()
            if V8:
                gh_hdr_at, gh_body = 0x50fe, 0x510c
                assert gh_body + len(gh) == 0x51fa, f"v8 GHASH body must end 0x51fa, got {gh_body+len(gh):#x}"
            else:
                gh_hdr_at, gh_body = 0x5122, 0x5130
                assert gh_body + len(gh) - 1 < 0x52c0, "ghash method exceeds 0x5130..0x52bf budget"
            newhdr = _st.pack('<HHHH', 0x2a3f, 0x5fd7, 0x571f, len(gh)) + _st.pack('<H', 0x0019) + bytes([0x00, 12, 3, 6])
            if V8:
                put(gh_hdr_at, newhdr, "crypto-header:GHASH@0x50fe(3arg/void,ml12,ms6)")
                put(gh_body, gh, "crypto-method:GHASH@0x510c")
            else:
                put(gh_hdr_at, newhdr, "verifyCert-header(GHASH:3arg/void,ml12,ms6)",
                    expect=bytes.fromhex('3f2ad75f1f577f01590009070303'))
                put(gh_body, gh, "crypto-method:GHASH@0x5130")
            # CTR crypto method: repurpose class13 removeCipherSuite @0x2790 (MAIN UPDATE 1).
            # header @0x2782..0x278f; body 0x2790..0x27ff (112B) < verifyPriorities 0x2879.
            ct = R.build_ctr_method()
            assert 0x2790 + len(ct) - 1 < 0x2879, "ctr method exceeds 0x2790..0x2878 budget"
            # keep original name=0x0e87; 3-arg/void
            ctrhdr = _st.pack('<HHHH', 0x0e87, 0x5fd7, 0x571f, len(ct)) + _st.pack('<H', 0x0019) + bytes([0x00, 10, 3, 5])
            put(0x2782, ctrhdr, "removeCipherSuite-header(CTR:3arg/void,ml10,ms5)",
                expect=bytes.fromhex('870e23571f574b00190002060104'))
            put(0x2790, ct, "crypto-method:CTR@0x2790")
            man["note"] += (" V4: + GHASH @0x5130 (238B, verifyCert) + CTR @0x2790 (112B, "
                            "removeCipherSuite), both 3-arg/void repurposed + header-patched. "
                            "Record handlers @0x539d/0x54be still pending (device-bound I/O).")
            ver = 'v4'
        if any(f in sys.argv for f in ('--emit-v5', '--emit-v6', '--emit-v7', '--emit-v8', '--emit-v9', '--emit-v10')):
            # V5: GCM WRITE handler, inline in write(@0x5d15)'s frame, 2-cave split
            # (MAIN UPDATE 3 approved). Trampoline @0x5df9; crypto half in Region C
            # (findDHKeyPair @0x54be), output half in Region B (checkForDH @0x539d),
            # chained by same-P5-page goto_w. Dormant: the trampoline tests
            # getIVLength()==4, true only for a negotiated GCM suite (not in priorities
            # yet), so M1 CBC (getIVLength=16) takes the byte-exact reproduce path.
            import m2_handlers as HH
            if V8:
                WR_BASE, OUT_BASE = 0x5493, 0x5402
                GH_CALL = bytes([0x07, 0x12, 0x0c, 0x51])
                p1 = HH.build_write_part1(WR_BASE, OUT_BASE, ghash_call=GH_CALL)
                p2 = HH.build_write_part2(OUT_BASE)
                assert len(p1) == 324, len(p1)
                assert len(p2) == 97, len(p2)
                assert WR_BASE + len(p1) == 0x55d7, hex(WR_BASE+len(p1))
            else:
                WR_BASE, OUT_BASE = HH.REGION_C, HH.REGION_B
                p1 = HH.build_write_part1(); p2 = HH.build_write_part2()
                assert len(p1) <= 0x5609 - 0x54be, "write part1 exceeds Region C"
                assert len(p2) <= 0x5480 - 0x539d, "write part2 exceeds Region B"
            # write header: bump maxLocals 14->28, maxStack 6->8 (handler locals<=26);
            # keep name/proto/ret/codesize/attrs/nsm/parm.
            wh = bytearray(code[0x5d07:0x5d07 + 14])
            wh[11] = 28; wh[13] = 8
            put(0x5d07, bytes(wh), "write-header(maxLocals28,maxStack8)",
                expect=bytes.fromhex('172dcf621f57dc01410002' + '0e0506'))
            tramp = bytes([0xa2]) + _st.pack('<h', WR_BASE - 0x5dfa)
            put(0x5df9, tramp, "write-trampoline->RegionC(goto_w)",
                expect=bytes([0x41, 0x3a, 0x33]))
            if not V8:
                assert code[HH.REGION_C:HH.REGION_C + 4] == bytes.fromhex('0edc080f'), "Region C anchor"
                assert code[HH.REGION_B:HH.REGION_B + 4] == bytes.fromhex('0e41de2c'), "Region B anchor"
            put(WR_BASE, p1, "write-handler-crypto-half@RegionC")
            put(OUT_BASE, p2, "write-handler-output-half@RegionB")
            man["note"] += (f" V5: + GCM WRITE handler (inline, trampoline @0x5df9; crypto "
                            f"half {len(p1)}B @Region C 0x54be, output half {len(p2)}B @Region B "
                            f"0x539d, goto_w-chained). write header maxLocals->28/maxStack->8. "
                            f"Dormant (getIVLength!=4 for CBC). READ handler pending device.")
            ver = 'v5'
        if any(f in sys.argv for f in ('--emit-v6', '--emit-v7', '--emit-v8', '--emit-v9', '--emit-v10')):
            # V6: GCM READ handler, 2-callable split (MAIN UPDATE 5 regions) + read splice.
            #   readGcmTag  @0x7243 (class27 addCipherSuite, 395B) call 07 1b 43 72 -- void
            #   readGcmOpen @0x2605 (class13 getSupported, 252B)  call 07 0d 05 26 -- int
            #   splice @0x596f -> test cave @0x5303 (checkCertificateType, dead).
            # Both methods EXECUTION-VALIDATED (m2_validate_read.py). Dormant: the splice
            # tests getIVLength()==4 (false for CBC/M1). The GCM rejoin @0x5a53 + MAC-bypass
            # are device-execution hypotheses (never exercised until a GCM suite negotiates).
            if V8:
                OPEN_HDR, OPEN_BODY, TAG_HDR, TAG_BODY = 0x51fa, 0x5208, 0x52ba, 0x52c8
                SPLICE_BASE = 0x55d7
                GH_CALL = bytes([0x07, 0x12, 0x0c, 0x51])
                TAG_CALL = bytes([0x07, 0x12, 0xc8, 0x52])
                OPEN_CALL = bytes([0x07, 0x12, 0x08, 0x52])
                tag = HH.build_read_gcm_tag_compact(TAG_BODY, ghash_call=GH_CALL)
                core = HH.build_read_gcm_open_core(OPEN_BODY, tag_call=TAG_CALL)
                spl = HH.build_read_splice_cave(SPLICE_BASE, open_call=OPEN_CALL)
                assert len(tag) == 314, len(tag)
                assert len(core) == 178, len(core)
                assert len(spl) == 40, len(spl)
                assert OPEN_HDR + 14 == OPEN_BODY and OPEN_BODY + len(core) == TAG_HDR
                assert TAG_HDR + 14 == TAG_BODY and TAG_BODY + len(tag) == 0x5402
                assert SPLICE_BASE + len(spl) <= 0x560a
            else:
                OPEN_HDR, OPEN_BODY, TAG_HDR, TAG_BODY = 0x25f7, 0x2605, 0x7235, 0x7243
                SPLICE_BASE = HH.READ_SPLICE_CAVE
                tag = HH.build_read_gcm_tag(); core = HH.build_read_gcm_open_core()
                spl = HH.build_read_splice_cave()
                assert len(tag) <= 0x73c0 - 0x7243, "readGcmTag exceeds class27 region"
                assert len(core) <= 0x2701 - 0x2605, "readGcmOpen exceeds class13 region"
                assert len(spl) <= 0x5358 - 0x5303, "read splice cave exceeds checkCertificateType"
            taghdr = _st.pack('<HHHH', 0x2d9b, 0x5fd7, 0x571f, len(tag)) + _st.pack('<H', 0x0019) + bytes([0x00, 20, 3, 8])
            corehdr = _st.pack('<HHHH', 0x011e, 0x5fd7, 0x5723, len(core)) + _st.pack('<H', 0x0019) + bytes([0x00, 21, 3, 8])
            if V8:
                put(TAG_HDR, taghdr, "readTag-header(3arg/void,ml20,ms8)")
                put(TAG_BODY, tag, "read-handler:readGcmTag_compact")
                put(OPEN_HDR, corehdr, "readOpen-header(3arg/int,ml21,ms8)")
                put(OPEN_BODY, core, "read-handler:readGcmOpen")
            else:
                put(TAG_HDR, taghdr, "addCipherSuite-header(readGcmTag:3arg/void)",
                    expect=bytes.fromhex('9b2d21591f576b00110001050205'))
                put(TAG_BODY, tag, "read-handler:readGcmTag@0x7243")
                put(OPEN_HDR, corehdr, "getSupported-header(readGcmOpen:3arg/int)")
                put(OPEN_BODY, core, "read-handler:readGcmOpen@0x2605")
            rtr = bytes([0xa2]) + _st.pack('<h', SPLICE_BASE - (0x596f + 1))
            put(0x596f, rtr, "read-trampoline->splice(goto_w)", expect=bytes([0x45, 0x33, 0x08]))
            if not V8:
                assert code[HH.READ_SPLICE_CAVE:HH.READ_SPLICE_CAVE + 4] == bytes.fromhex('0e3f0805'), "splice cave anchor"
                assert code[HH.READGCM_TAG_ENTRY:HH.READGCM_TAG_ENTRY + 4] == bytes.fromhex('0e37db1b'), "readGcmTag anchor"
                assert code[HH.READGCM_ENTRY:HH.READGCM_ENTRY + 4] == bytes.fromhex('dd08023d'), "readGcmOpen anchor"
            put(SPLICE_BASE, spl, "read-splice-test-cave@0x5303")
            man["note"] += (f" V6: + GCM READ handler 2-callable split: readGcmTag {len(tag)}B "
                            f"@0x7243 (07 1b 43 72) + readGcmOpen {len(core)}B @0x2605 (07 0d 05 26), "
                            f"execution-validated; read splice {len(spl)}B @0x5303 trampoline @0x596f. "
                            f"Dormant. GCM rejoin @0x5a53 + MAC-bypass are device-execution hypotheses.")
            ver = 'v6'
        if any(f in sys.argv for f in ('--emit-v7', '--emit-v8', '--emit-v9', '--emit-v10')):
            # V7 (MAIN UPDATE 7): add 0xC02F/0xC02B -> map key 0x2f in
            # TLSCipherSuites.getKeyExchangeAlgorithm @0x70d5, so the GCM suites resolve to
            # keyex-id 1 (342 MAP[0x2f]=Byte(1), verified by dumping the 44 inline <clinit>
            # puts @0x768b..0x79c4; M1 makes NO map edit) -- the SAME id the device-verified
            # M1 C027/C023 use, reusing M1's ECDHE SKE(@0x3657 EC handler)/CKE path.
            # Trampoline @0x70d6 overwrites getstatic (6d 1b 70; orphan 0x70d9=00) -> goto_w
            # cave @0x7425 (48B nop pad after getPriority's areturn). Cave normalizes
            # C02F/C02B to 0x2f and jumps to the live map.get tail @0x7103; any other suite
            # jumps back into M1's live C027/C023/003C if-chain @0x70da, so M1 suites stay
            # byte-identical in behavior. No header change (stack/locals unchanged).
            kcave = HH.build_keyex_gcm_cave(); ktr = HH.build_keyex_trampoline()
            assert len(kcave) <= 0x7455 - HH.KEYEX_CAVE, "keyex cave exceeds nop region 0x7425..0x7454"
            assert code[HH.KEYEX_CAVE:HH.KEYEX_CAVE + len(kcave)] == bytes([0xcc]) * len(kcave), \
                "keyex cave region not all-nop (0xcc)"
            put(HH.KEYEX_METHOD_GETSTATIC, ktr, "keyex-trampoline->cave(goto_w)",
                expect=bytes([0x6d, 0x1b, 0x70]))
            put(HH.KEYEX_CAVE, kcave, "keyex-gcm-cave@0x7425(C02F/C02B->0x2f)")
            man["note"] += (f" V7: + getKeyExchangeAlgorithm C02F/C02B -> map key 0x2f (keyex-id 1): "
                            f"trampoline @0x70d6 -> {len(kcave)}B cave @0x7425, which reaches the live "
                            f"map.get tail @0x7103 (normalized) or M1's cases @0x70da (other suites). "
                            f"342 MAP[0x2f]=Byte(1) verified; reuses M1 ECDHE SKE/CKE (id 1). M1 suites "
                            f"byte-exact. AUDIT of live suite-dependent paths: getConnectionState (M2 "
                            f"routing caves already C02F/C02B-aware), checkCipherSuite @0x5140 (generic "
                            f"membership loop + i2s normalize, suite-agnostic), cert-capability @0x5130 "
                            f"(blanket enter;return bypass), SKE/CKE/ext EC (keyed on keyex-id 1, shared "
                            f"with C027/C023), getPriority/supported (Stage B, separate opt-in). No "
                            f"getPublicKeyAlgorithm patch exists in M1, so C02F(RSA)/C02B(ECDSA) inherit "
                            f"the working C027/C023 auth. Dormant: GCM still not advertised until Stage B.")
            if V9:
                # V9: fix the GCM write/read pre-wrapper failures found in Stage B.
                # - generateEncryptor: M1 explicit-IV code called engine.vslot4(ivObj)
                #   on the raw AESEncryptorEngine installed for GCM, before the record
                #   splice could run; return NullEncryptor wrapper when MAC length ==0
                #   (GCM / plaintext) and keep exact CBC explicit-IV path otherwise.
                # - generateDecryptor: return NullDecryptor wrapper when MAC length ==0
                #   instead of constructing SSLBlockDecryptor around the raw AES engine;
                #   the GCM read splice handles decryption/authentication itself.
                import m2_handlers as HHV9
                ge9 = HHV9.build_gcm_safe_generate_encryptor(0x63a7)
                put(0x63a7, ge9, "generateEncryptor:GCM-safe(59B; MAClen==0->NullEncryptor)")
                put(0x634f, bytes.fromhex('de24960d'), "generateDecryptor:GCM-safe(MAClen==0->NullDecryptor)",
                    expect=bytes.fromhex('de0ca00d'))
                man["note"] += (" V9: GCM-safe generateEncryptor (MAClen==0->NullEncryptor) + "
                                "generateDecryptor (MAClen==0->NullDecryptor); j0 counter-carry fix in "
                                "write-seal (copy 12 bytes then set j0[15]=1).")
                if V10:
                    man["note"] += (" V10: GCM cipher-param block corrected: slot25=setIVSize(4) and "
                                    "slot19=setKeyMaterialLength(16); V9 had those swapped, so "
                                    "getIVSize stayed 16 and GCM record/kex paths did not activate.")
                    ver = 'v10'
                else:
                    ver = 'v9'
            else:
                ver = 'v8' if V8 else 'v7'
        out = OPENCODE + f'/code_candidate_{ver}.bin'
        open(out, 'wb').write(patched)
        man["sha256"] = hashlib.sha256(patched).hexdigest(); man["size"] = len(patched)
        mp = os.path.dirname(__file__) + f'/m2_candidate_{ver}_manifest.json'
        open(mp, 'w').write(json.dumps(man, indent=2))
        print(f"\n(--emit-{ver}) wrote {out} ({len(patched)}B); manifest {mp} ({len(man['patches'])} patches)")
        print("  Pages: P7 routing, P2 conn-state" + (", P5 GHASH method" if ver == 'v4' else '') + ". GCM dormant.")
        print("  Device test: M1 CBC (:8464/:8465) MUST still pass (conn-state trampoline live).")
        print("  PENDING for full GCM: CTR method entry + record handlers @0x539d/0x54be.")
