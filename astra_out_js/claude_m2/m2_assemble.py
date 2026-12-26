#!/usr/bin/env python3
"""
m2_assemble.py -- emit the M2 AES-128-GCM bytecode payloads and a machine-
readable patch/precheck table for BB 9900 OS 7.1.0.342 net_rim_crypto-10.

Run:  python3 m2_assemble.py            # prints summary
      python3 m2_assemble.py --json     # writes CLAUDE_M2_GCM_342_PATCH_TABLE.json

Status honesty
--------------
The crypto *logic* (gfmul/ghash/ctr) is assembled with authoritative opcodes
and VALIDATED BY EXECUTION against NIST SP 800-38D (see m2_validate.py), and
is CF/stack-clean (see m2_stackcheck.py). What is NOT yet resolvable from the
data on disk, and therefore blocks integration, is listed in M2_BLOCKERS.
Those are exact 342 facts, not guesses, and each says what evidence unblocks it.
"""
import json, os, sys, hashlib
sys.path.insert(0, os.path.dirname(__file__))
import m2_gcm_routines as R
import m2_stackcheck as SC
import m2_record as MR

OUT_JSON = '/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_M2_GCM_342_PATCH_TABLE.json'

ROUTINES = [
    ('gfmul', R.build_gfmul, 'A[16] = A * H in GF(2^128), bit-reflected (right-shift/XOR). '
                             'locals 0=A 1=H 2=V 3=Z 4=i 5=j 6=carry 7=cur. void.'),
    ('ghash', R.build_ghash, 'Y[16] = GHASH_H(data), data length multiple of 16. '
                             'locals 0=H 1=data 2=dlen 3=Y 4=off 5=j. calls gfmul(Y,H). areturn Y.'),
    ('ctr',   R.build_ctr,   'AES-CTR into out[]; counter block = iv12||be32(counter), '
                             'counter starts at ctr0 (GCM data=2). locals 0=eng 1=iv 2=ctr0 '
                             '3=data 4=dlen 5=out 6=cb 7=ks 8=off 9=counter 10=k 11=n. void.'),
]

# -------- blockers: exact missing 342 facts (no guessing) --------
M2_BLOCKERS = [
    {
        "id": "AES-ORDINAL",
        "severity": "resolved",
        "summary": "342 AES block-encrypt ordinals CONFIRMED byte-exact.",
        "detail": (
            "Extracted 342 net_rim_crypto-1 (opencode_work/analysis_backup/tls342/"
            "net_rim_crypto-1_342_*). AESEncryptorEngine class #3 virtual #5 encrypt @0x06e6 "
            "body 0e 6700 6701 40 39 42 3b 01080006 1f (single-block ECB forward to crypto "
            "token). ctor(AESKey)@0x088f parm2 -> ctor(AESKey,16)@0x073e. AESKey ctor(byte[])"
            "@0x0397. So b9 04 01.. / b9 03 03.. / 04 03 e6 06 05 are valid on 342."
        ),
        "unblock": "DONE.",
    },
    {
        "id": "AES-MODE",
        "severity": "resolved",
        "summary": "encrypt() is single-block ECB on 342 (confirmed).",
        "detail": ("encrypt @0x06e6 forwards one 16-byte block to the AES crypto token; CBC "
                   "is the separate AESCBCEncryptorEngine class. ECB single-block confirmed, "
                   "exactly what CTR/GHASH need."),
        "unblock": "DONE.",
    },
    {
        "id": "CONNSTATE",
        "severity": "specified",
        "summary": "getConnectionState GCM routing fully specified (assembled blocks).",
        "detail": (
            "TLSCipherSuiteFactory.getConnectionState @0x6db9: cipher-param switch @0x6de1, "
            "MAC switch @0x6f9b. SSLConnectionState fields 13=key 14=IV 15=enc 16=dec. "
            "GCM cipher-param block = AES-128-CBC template @0x6f50 with setIVLength 0x10->0x04; "
            "GCM MAC block = NULL-MAC @0x7051 (MAClen 0, algo null). See m2_record.py."
        ),
        "unblock": "Pin the suite->cipher-id value and place the two case blocks in a cave.",
    },
    {
        "id": "RECORD-DATAPATH",
        "severity": "hard-designed",
        "summary": "AEAD record branch fully DESIGNED (seq/AAD/nonce pinned); assembly + device loop remain.",
        "detail": (
            "SSLRecordProtocol.write @0x5d15 builds byte[13+ptlen+macLen] with a 13-byte prefix "
            "= seq(8,upper4=0)||type(1)||ver(2)||len(2) at 0x5d76-0x5de5 = TLS1.2 MAC header == "
            "GCM AAD. Sequence number = record-protocol FIELD 4 (32-bit, auto-incremented at "
            "0x5db4: dup_x1;iconst_1;iadd;putfield fld4). macLen = state slot9 getMACLength (0 "
            "for GCM). GCM branch marker = state IVLength==4 (CBC AES=16). write: "
            "explicit_nonce=seq8, nonce=implicitIV4||nonce8, ct=CTR(engine,nonce,2,pt), "
            "tag=GHASH(H,AAD||ct||lenblk)^AES(nonce||1), payload=nonce8||ct||tag16, "
            "reclen=8+ptlen+16. read @0x5870 mirrors with tag verify before plaintext release. "
            "Engine = raw AESEncryptorEngine (crypto-1 #3), NOT the CBC #0x0f engine built by "
            "generateEncryptor @0x63a7 (new_lib mod=03 cls=0f + mod=05 cls=29, init @0x1509)."
        ),
        "unblock": (
            "Assemble the write/read AEAD branch (~250-400B) calling the validated cave "
            "routines, wire the IVLength==4 test, place in cave. Record-size/buffer-offset "
            "finalization needs the M1-style device staging loop (only device-dependent item)."
        ),
    },
    {
        "id": "SUITE-CIPHERID",
        "severity": "resolved-designed",
        "summary": "Suite routing solved via two default-redirect caves (no switch surgery).",
        "detail": ("getConnectionState @0x6db9 is called with the RAW selected suite fld19 "
                   "(serverHello @0x3358: factory.getConnectionState(fld19), slot3). The two "
                   "lookupswitches @0x6de1 / @0x6f9c switch on it directly (keys 0x2f/0x3c/0x35 "
                   "= wire suites); M1 routes its ECDHE-CBC-SHA256 suites via the DEFAULTS "
                   "(switch1 default -> 0x6f50 AES-128-CBC; switch2 default -> 0x705b = M1's "
                   "MD5->SHA256 case). GCM: repoint switch1 default -> CAVE1 and switch2 "
                   "default -> CAVE2 (2-byte default edits). CAVE1: if i2s(suite) in "
                   "{-16337=0xC02F, -16341=0xC02B} -> GCM cipher-param block (goto_w 0x6f9b) "
                   "else -> 0x6f50. CAVE2: same test -> 0x7051 (NULL-MAC == AEAD) else -> "
                   "0x705b. CBC suites (explicit positive keys) and M1 0xC027/0xC023 (-> CBC "
                   "default) are untouched. Caves assembled in m2_record.py (20B each + 33B "
                   "GCM params). Priority @0x378: add unsigned 0x0000C02F/0x0000C02B."),
        "unblock": "Place caves in a cave region, byte-verify, add priority rows.",
    },
    {
        "id": "KEYSCHED",
        "severity": "resolved",
        "summary": "Key expansion is data-driven — NO patch needed.",
        "detail": ("TLSHandshakeProtocol.generateKeyMaterial @0x851e derives key_block sizing "
                   "from the connection-state params: MAC-key size = getMACLength (slot9), "
                   "cipher-key size = getKeyLength (slot5), implicit IV is PRF-derived with "
                   "length = getIVLength (slot12), gated on block type (slot4==2) and "
                   "!exportable (slot7). Our GCM conn-state block sets key16/IV4/MAC0, so the "
                   "schedule emits 16+16 keys, 4+4 implicit IVs, 0 MAC keys automatically."),
        "unblock": "DONE (no key-expansion patch required).",
    },
    {
        "id": "CAVE",
        "severity": "soft",
        "summary": "Cave placement for GCM routines + record driver vs live M1 image.",
        "detail": ("Core routines 347B + record driver est. ~250-400B. Place in WTLS region "
                   "(~12KB) and byte-verify no overlap with live M1 patches (e.g. getKeyExchange"
                   "Algorithm overlap 0x70ec..0x710a per CODEX_HANDOFF)."),
        "unblock": "Pick offsets in code_patched_cur.bin and byte-verify no overlap.",
    },
]


def build_all():
    entries = []
    for name, fn, desc in ROUTINES:
        code = fn()
        chk = SC.check(code, 0, len(code))
        entries.append({
            "name": name,
            "description": desc,
            "size_bytes": len(code),
            "maxStack": chk['maxstack'],
            "maxLocals": chk['maxlocals'],
            "reachable_insns": chk['reachable'],
            "cf_errors": chk['errors'],
            "hex": code.hex(),
            "sha256": hashlib.sha256(code).hexdigest(),
            "contains_unverified_aes_call": name == 'ctr',
        })
    return entries


def main():
    entries = build_all()
    table = {
        "artifact": "AES-128-GCM M2 bytecode for BB 9900 OS 7.1.0.342 net_rim_crypto-10",
        "generated_by": "m2_assemble.py (Claude offline session)",
        "opcode_source": "coddec Opcodes.java/OpcodeSize.java (authoritative)",
        "aes_block_call": {
            "module": R.AES_MOD,
            "routine": R.AES_ENC_ROUT,
            "parm": R.AES_ENC_PARM,
            "verified_on_342": True,
            "note": ("Confirmed byte-exact against extracted 342 net_rim_crypto-1: "
                     "AESEncryptorEngine (class #3) virtual #5 encrypt @0x06e6 body "
                     "0e 6700 6701 40 39 42 3b 01080006 1f (single-block ECB forward to "
                     "crypto token). ctor(AESKey)@0x088f parm2 -> ctor(AESKey,16)@0x073e. "
                     "AESKey(net_rim_crypto #1) ctor(byte[])@0x0397 parm2 (Main-extracted)."),
        },
        "routines": entries,
        "validation": {
            "nist_sp_800_38d": "PASS by execution (TC2 empty, TC3 multi-block, TC4 with AAD)",
            "ctr_vs_reference": "PASS",
            "decrypt_roundtrip": "PASS",
            "tamper_detect": "PASS (flipped ciphertext byte changes tag)",
            "harness": "m2_validate.py (BBVM interpreter runs the actual assembled bytes)",
            "stack_cf": "clean (m2_stackcheck.py)",
        },
        "cipher_suites": {"0xC02F": "ECDHE_RSA_AES128_GCM_SHA256",
                          "0xC02B": "ECDHE_ECDSA_AES128_GCM_SHA256"},
        "connection_state_blocks": {
            "getConnectionState": "0x6db9 (TLSCipherSuiteFactory)",
            "cipher_param_switch": "0x6de1 (default 0x6f90)",
            "mac_switch": "0x6f9b (default 0x7075)",
            "aes128_cbc_template": "0x6f50",
            "null_mac_template": "0x7051",
            "ssl_connection_state_fields": {"13": "cipherKey", "14": "IV",
                                            "15": "encryptorEngine", "16": "decryptorEngine"},
            "gcm_cipher_params_hex": MR.build_gcm_cipher_params().hex(),
            "gcm_cipher_params_note": "= AES-128-CBC template with setIVLength 0x10->0x04; ends goto_w 0x6f9b",
            "gcm_mac_params_reuse": "point GCM suites to existing NULL-MAC block @0x7051 (no new MAC block)",
        },
        "suite_routing": {
            "call_site": "serverHello @0x3358: factory.getConnectionState(fld19=selected suite), slot3",
            "switch1": "0x6de1 (cipher params), default edited 0x6f50 -> CAVE1",
            "switch2": "0x6f9c (MAC), default edited 0x705b -> CAVE2",
            "default1_cave_hex_example_base0": MR.build_default1_cave(0, 0x40).hex(),
            "default2_cave_hex": MR.build_default2_cave(0).hex(),
            "cave_note": ("CAVE1: aload_1;i2s;sipush 0xC02F;if_icmpeq G;aload_1;i2s;sipush "
                          "0xC02B;if_icmpeq G;goto_w 0x6f50;G:goto_w <gcm_params>. CAVE2 same "
                          "test -> goto_w 0x7051 else goto_w 0x705b. (goto_w offsets shown are "
                          "placeholders for base 0 / example target; fix at final cave placement.)"),
            "key_expansion": "no patch (data-driven from state key/IV/MAC lengths; see KEYSCHED)",
        },
        "record_splice_v2": {
            "status": "V3: routing(P7)+connstate caves(P2)+static patches byte-exact; crypto method+handlers pending device",
            "page_model": "0x1000 pages @ independent runtime bases; caves must be in-page+mapped (0x*e70 tokens)",
            "routing_caves_P7": "gcm_params@0x6e96, cave1@0x6eb7, cave2@0x6ecb (dead NULL/RC4/DES case-bodies)",
            "routing_defaults": {"0x6e94": "bc00->2300", "0x704f": "0c00->7cfe"},
            "connstate_write": "trampoline @0x23ef (corrected; handoff said 0x23f0) -> P2 cave 0x2701, 61B",
            "connstate_read": "trampoline @0x22d9 -> P2 cave 0x273e, 61B; setDecryptorEngine=slot36 (was wrongly 28)",
            "record_anchors": "write @0x5d15 (seq=fld4, out=fld24.write slot5); read @0x5870",
            "rejected_v1_caves": {"0x5400": "LIVE checkForDH 0x53e3..0x548f", "0xa400": "unmapped page 0x9e70"},
            "dead_space": {"P5_verifyCert": "0x5159..0x5302 (426B)", "P7_switch_cases": "0x6e96..0x6f50 (186B)",
                           "P2": "none located", "CH_post_clientHello": "~0x315e..0x31a4 (~71B, verify)"},
            "C2_crypto_callability": "repurpose dead verifyCertificateCapabilities method (inline gfmul into ghash); confirm slot+header",
            "B2_implicit_iv": "putfield/getfield on a free SSLConnectionState field (no getIV/setIV accessor exists); confirm index",
            "B1_key_object": "AESEncryptorEngine ctor @0x088f accepts 0x4e0c-derived local5 directly?",
            "transform_validated": "m2_validate.py::test_tls_record == pycryptodome AES-GCM oracle",
            "asks": "P2 dead cave >=110B; 2nd P5/P6 dead region or new scan page w/ proven dead bytes; verifyCert slot+header; free connstate field",
        },
        "status": "V7_FINAL_OFFLINE_COMPLETE:candidate042653e1_reproducible_28patches+keyex_C02F_C02B->0x2f(id1)+opt-in_enable_IN-PLACE_16B@0x378+m2_validate_v7_PASS;STAGE_A_dormant+STAGE_B_optin;AUDIT_all_suite-dependent_paths_clean;READ_SPLICE_DEVICE_HYPOTHESES_ONLY",
        "v7_keyex": {
            "method": "TLSCipherSuites.getKeyExchangeAlgorithm @0x70d5",
            "patch": "trampoline @0x70d6 (getstatic 6d1b70 -> goto_w; orphan 0x70d9=00) + 35B cave @0x7425 (48B nop pad)",
            "semantics": "C02F/C02B -> map key 0x2f -> keyex-id 1 (342 MAP[0x2f]=Byte(1), 44 <clinit> puts @0x768b..0x79c4, NO M1 map edit); reuses M1 ECDHE SKE@0x3657/CKE path. M1 C027/C023/003C byte-exact (cave jumps back @0x70da for non-GCM).",
            "audit": "getConnectionState (M2 routing caves already C02F/C02B); checkCipherSuite @0x5140 (generic membership+i2s, suite-agnostic); cert-cap @0x5130 (blanket bypass); SKE/CKE/ext EC (keyex-id-1-keyed, shared w/ C027/C023); no getPublicKeyAlgorithm patch -> C02F(RSA)/C02B(ECDSA) inherit C027/C023 auth.",
        },
        "v7_stage_b_inplace": "16B in-place @data 0x378: {C027,C023,003C,002F} -> {C02F,C02B,C027,C023}; data size 36780 unchanged; NO growth/header/re-sign; reversible. data_gcm_enabled.bin=36cf169e.",
        "blockers": M2_BLOCKERS,
        "total_core_bytes": sum(e['size_bytes'] for e in entries),
    }
    if '--json' in sys.argv:
        with open(OUT_JSON, 'w') as f:
            json.dump(table, f, indent=2)
        print('wrote', OUT_JSON)
    print(f"opcode source: authoritative (coddec)")
    for e in entries:
        print(f"  {e['name']:7s} {e['size_bytes']:3d}B  maxStack={e['maxStack']} "
              f"maxLocals={e['maxLocals']} cf_errors={len(e['cf_errors'])}")
    print(f"  total core = {table['total_core_bytes']}B")
    print(f"  status = {table['status']}  ({len(M2_BLOCKERS)} blockers, "
          f"{sum(1 for b in M2_BLOCKERS if b['severity']=='hard')} hard)")


if __name__ == '__main__':
    main()
