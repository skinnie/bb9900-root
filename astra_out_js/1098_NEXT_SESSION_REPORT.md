# 1098 next-session report (2026-12-27)

Session focus: hammer the BB 9900 OS 7.1.0.1098 TLS 1.2 target on all offline fronts while no 1098
handset is attached. Working 342 phone was not touched. User hardware decision (step 0): **"4 then 2"** —
continue offline-only now (M2 port, signing re-audit, emulator/simulator later), then designate a
**non-342 test 9900** to load stock 7.1.0.1098 with a verified stock restore path before any 1098 device test.

## Progress / ETA (rule 5)

| Workstream | % | Notes |
|---|---|---|
| 342 M1 + M2/GCM | 95% | device-verified on 342 (unchanged this session); residual: on-device reentry app test, system-wide app coverage |
| 1098 M1 offline profile | 100% offline | READY (`be26487a…`), 88/88 validator; device residuals remain |
| 1098 M2/GCM offline port | 100% offline | **NEW**: `eea307e4…` M1+M2 cod, 53/53 validator, BBVM oracles pass |
| 1098 RAM-staging offline payload | 100% offline | **NEW**: write tables, markers/PAT, fixup-hole checklist, calibrate/emit-plan, stage configs; 116/116 verify (M1 and M1+M2) |
| 1098 signing / patched-OS re-audit | offline complete | **NEW**: 1098 SFI secure gate verified, COD verifier strictness verified; candidate tests ranked |
| 1098 browser exploit constants offline | 100% offline | **NEW**: constants derived (`claude_1098_exploit/`): JSC vtable, OWK gadget, reprotectRegion, KGSL wrappers, `/dev/null` read slot; adapted template scaffold (not device-tested); remaining: 1098 server/write-flow integration + handset |
| 1098 offline staging pipeline (server + generated cipher/scan/verify) | 100% offline | **NEW**: `claude_1098_exploit/` (`dyn_server_1098.py`, `build_1098_cipher_template.py`, `start_1098.sh`, validator 16/16 PASS, cipher stub capstone check clean; not device-tested) |
| 1098 device bring-up | 0% | blocked on non-342 1098 handset |
| App/integration | 35% | on-device `/reentry` prototype installed on 342 pending icon test |

**Next concrete milestone ETA**: 1098 device bring-up once a test handset + restore path exist (~1–3 days
of device work for exploit port + scan/calibrate + stage; no calendar date without hardware). Full 1098
system-wide goal: depends on that + whether patched-OS/signing route opens (research).

## Deliverables (all committed)

### 1. 1098 M1+M2 offline build — `astra_out_js/claude_1098_m2/`
- `m2_build_1098.py` / `m2_validate_1098.py` / `tls1098_m2_patch_table.json` /
  `crypto-10_1098_M1M2_patched.cod` / `1098_M2_GCM_PORT_REPORT.md`.
- Output: size-neutral 85504 B, sha256 **`eea307e4ce200ceb2de36725b62418c7a86d3602d9af127bd54e3fd392007892`**
  (base M1 `be26487a…070e`, stock `13a28e89…0d04`).
- 34 code patches + 4 data fixup-table patches; validator **53/53 PASS** (10 device residuals); BBVM
  writer oracle 12/12 sizes exact (incl. 4064/4080), read oracle 30/30 decrypt + 30/30 tamper reject.
- Mapping: 1098 TLS code = 342 offset − 0x11c1, class ordinals − 6. Tokens: AES `04 02 e6 06 05`, CTR
  `07 15 03 61`, GHASH `07 0c 42 41`, readTag `07 0c a6 41`, readOpen `07 0c dc 41`; GCM routing caves
  0x5cd5/0x5cf6/0x5d0a, switch defaults 0x5cd3/0x5e8e, conn-state caves 0x4241/0x427e, routines in WTLS
  dead tail 0xbf0a..0xc209, keyex GCM cave 0x4416 (C02F/C02B→key 0x01), TLSP_hash guards 0x7870/0x78d1
  `9e→9c`. New fixup placeholders: 17 arraycopy (width 4), 2 write + 1 read (width 2).
- Device residuals: GCM data-path execution, conn-state vtable slot assumptions, overlong-LEB padding
  acceptance, `generateEncryptor` wrapper execution, TLS-only (SSL30 GCM not extended), stale signature.

### 2. 1098 offline RAM-staging payload — `astra_out_js/claude_1098_stage/`
- Report `1098_STAGING_PREP_REPORT.md`; tools `staging_1098_build.py` (`--target m1m2|m1`, `--S/--D`),
  `staging_1098_calibrate.py`, `staging_1098_emit_plan.py`, `emit_1098_stage_skeletons.py`,
  `verify_staging_1098.py`.
- **M1+M2 combined (default)**: 62 writes / 63 page chunks; pages code 1,2,4,5,6,7,11,12 + data 3;
  **31 fixup holes** (11 M1 width-2 + 17 M2 arraycopy width-4 + 3 M2 write/read width-2) with stock donor
  candidates of the same member/classref (read donors BEFORE writes); `stock_fixup_sites_inside` width-aware
  precheck exceptions; data fixup tables (≥0x5e56) excluded.
- **M1-only** (`*_m1_*` suffix): 28 writes / 29 chunks, 11 holes.
- **Markers/PAT**: 12-byte unique 0xFF-free markers (primary+2 fallback, distinct first bytes) for code
  pages 0–13 and static-data pages 0–3; 342-format PAT (18 primaries, slots 0x100..0x188); S/D calibration
  from marker low12 (defaults S=0x190, D=0x4f4); runtime rule
  `page_base[(off+S)>>12] + ((off+S)&0xfff)`.
- `stage_scan_1098_pat_config.js`, `stage_cipher_1098_writes_config.js`, `stage_verify_1098.js`; 342 exploit
  primitives remain `@@1098_TODO_LEAK@@` (device-only).
- Offline verification: **116/116 PASS** for M1+M2 and M1-only (simulated runtime memory after donor reads +
  writes + donor copies equals final cod at every changed site).

### 3. Signing / patched-OS re-audit — `astra_out_js/claude_1098_signing/`
- Report `1098_SIGNING_REAUDIT_2026-12-27.md` + scripts; addendum
  `COD_VERIFIER_STRICTNESS_2026-12-27.md`.
- **1098 secure model (VERIFIED from SFI)**: `secure = (ctx+0x70 != 0) ? 1 : (ctx+0x78 != 0)` (helper
  0x401a4e40); `Ce_CodeSigning_verify` 0x401adcb4 accepts unsigned when secure==0 (fallback 0x401adc68).
  `ctx+0x70` from `RimGetDeviceHardwareInfo` byte +0x3c; `ctx+0x78` hashed DEV property
  `(0xc10c7fcd,0x75e94c2a)`; `ctx+0x79` APP token. **Property 0x32 is a tick/time offset on 9900**, not the
  signing gate (1098 bytes + live 342 drift); 342 (5.1.0.276) structure identical — reconciles the prior
  9930 session-18 formula conflict.
- **BORK/Nessus debug dispatcher** 0x4019bfe8 commands 0x40–0x43 toggle APP/DEV properties → ctx+0x79/0x78;
  gated by 0x401a4e88; dispatcher callers on 1098: 0x4019eefc and 0x401a1a9c. Clearing 0x78 only helps if
  live `ctx+0x70 == 0` (UNTESTED; top read-only live hypothesis).
- **1098 SFI integrity**: header counts `[0x45,0x17,0x1a6,0x8]`, pointers 0x5c4798/0x5c47d0/0x5c47f0;
  69-record hash table at 0x5c47f0 (16691 pages = 98.93% of SFI); two all-FF unsigned CFP sig triplets +
  signed RIMOS/RIMUMP triplets. `.osbl_2m.bin` is 342 chevka (100%), NOT 1098 (16.03%).
- **COD signature proof**: stock 1098 crypto-10 `key 0x33` (SFI blob VA 0x40506a35) = `00 01 FF*105 00 ||
  SHA1(file[0:0x14b58])` over header+code+data. **Verifier strictness (addendum)**: RSA path 0x40260370 is
  strict canonical PKCS#1 v1.5 (`00 01`, FF run, `00`, remaining length exactly 0x14 raw SHA-1 or 0x23
  DigestInfo-prefix+hash, exact compare) → no e=3 Bleichenbacher laxness; re-sign/forgery stays DEAD.
- Ranked hypotheses: (1) live read ctx+0x70/0x78/0x79 then BORK 0x41/0x43 if ctx+0x70==0 — **342 live re-challenge 2026-12-27 resolved this: ctx+0x70=1, ctx+0x78=0, ctx+0x79=0, ctx+0x74=169; BORK 0x9A denied 0x71; volume dead (`PERSISTENCE_RECHALLENGE_2026-12-27.md`); 1098 read now confirmation only**; (2) 1098 SFI
  root-hash/signature-blob/not-signed/table-swap flash edge-case suite (spare 1098 only, one variable per
  test, stock autoloader recovery); (3) BootROM PSIRT 000036557 / Cellebrite RAMLoader piggyback; (4)
  Loader.exe host-skip (host-only; device WRITE_RAM_VERIFY/EXECUTE_RAM remains); (5) stripped-sig
  secureIndex=255 system modules (high risk). Dead: NVS/property 0x32, forged/re-signed CODs, plain SFI
  code patch, count-zero, unsigned LDRAppend, BootROM opcode scan, QC EDL.

## 4. Device prerequisites still missing

- a non-342 BB 9900 test unit on stock 7.1.0.1098 (PL 5.1.0.705) with verified stock restore;
- 1098 browser→KGSL chain constants: browser/JSC/OWK comparison done offline (`1098_BROWSER_FEASIBILITY_2026-12-27.md`): same `Array.prototype.sort` UAF and same gadget/trampoline structure in 1098, remapped vtable `0xd4cb68`, OWK gadget `0x39ed14`, reprotectRegion `0x6542fc`, OWK mprotect stub `0x25f7f8`; still need 1098 OWK KGSL wrapper entries (`driver_enter` etc.) and 1098 kernel/VFS addresses (offline/device) + runtime page-table/descriptor addresses;
- on-device scan/baseline/encdec/snitrust runtime sites (342 payload still hardcodes 342 offsets; our prep
  gives 1098 PAT + final write/hole plan);
- 1098 device verification of M1/M2 device residuals listed above.

## 5. Suggested next offline steps (no hardware)

1. Simulator/emulator exploration (official 9900 sim 7.1.0.318 under Wine, backup/restore): test whether
   1098 `net_rim_crypto-10` (M1 / M1+M2) can load/exercise TLS against local test servers; document
   loader/signature/API mismatches. (Dedicated task also at `TASKS_FOR_ASTRA_SIMULATOR_2026-12-26.md`.)
2. Audit 1098 native-method gate (`RIMAPPSA2`) to close the stripped-sig secureIndex hypothesis offline.
3. Extract/disassemble 9900 Loader.exe from the stock 1098 autoloader and diff RIM_CFP verify/RAM logic vs
   9930 session 29; model BORK transport/reachability offline.
4. Prepare exact 1098 flash test image set + NAND block map for SFI edge-case tests once a spare 1098
   handset exists (do not flash without user go-ahead).
