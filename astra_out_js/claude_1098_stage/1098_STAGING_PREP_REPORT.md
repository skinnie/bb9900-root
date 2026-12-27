# 1098 offline staging prep — report (2026-12-27)

Scope: §6 offline prep list of `astra_out_js/claude_1098_re4/1098_STAGING_PLAN_2026-12-26.md`, covering the
READY 1098 M1 profile (`astra_out_js/claude_1098/crypto-10_1098_M1_patched.cod`, sha256 `be26487a…070e`).
All offline/read-only on inputs; artifacts under `astra_out_js/claude_1098_stage/`. No device action.

## Artifacts

| file | purpose |
|---|---|
| `staging_1098_build.py` | builds all JSON artifacts from stock/M1 `.cod` + v13 manifest (+ optional M2 table); `--S/--D` override |
| `staging_1098_runtime_writes.json` | parameterized runtime write table: 36 writes → 37 page chunks (9 pages), stock prechecks, loader-fixup exceptions |
| `staging_1098_markers.json` | 12-byte unique markers (primary + 2 fallbacks) for code pages 0–13 and data pages 0–3 with offset rules |
| `staging_1098_scan_pat.json` | 342-format `PAT` table (18 primary markers, slots 0x100+8·i, 144 B OUT) |
| `staging_1098_fixup_checklist.json` / `.md` | 11 cave `ff ff` operand sites + donor candidate sites (same member/classref) |
| `staging_1098_calibrate.py` | scan results → calibrated S/D + page bases JSON (fails on inconsistency) |
| `staging_1098_emit_plan.py` | bases JSON → flat plan (precheck list, write ops, donor copy ops, flush page bases) |
| `verify_staging_1098.py` | independent simulation verifier — **115/115 PASS** |
| `stage_scan_1098_pat_config.js` | scan PAT config + `calibrate1098()` helper |
| `stage_cipher_1098_writes_config.js` | tokenized write/precheck/donor config (`@@CP<n>@@`, `@@DP<n>@@` tokens) |
| `stage_verify_1098.js` | verify probe skeleton for 1098 (M1 CBC + M2 GCM expected sets) |
| `emit_1098_stage_skeletons.py` | regenerates the JS configs from JSON |

## 1. Runtime mapping model (calibrated on device)

Inherited from the 342 device-verified mapping and re-derived here as a parameterized model:

```
code: runtime_addr(code_off) = page_base[(code_off + S) >> 12] + ((code_off + S) & 0xfff)
data: runtime_addr(data_off) = data_page_base[(data_off + D) >> 12] + ((data_off + D) & 0xfff)
```

- `S` default `0x190`, `D` default `0x4f4` (both 342-verified). **Do not assume them on 1098** — the scan stage
  calibrates them: for every found marker, `SHIFT = ((found_addr & 0xfff) − (marker_file_off & 0xfff)) & 0xfff`;
  all code markers must agree on `S`, all data markers on `D` (`staging_1098_calibrate.py` enforces this and that
  `page == (file_off + SHIFT) >> 12`). Page base = `found_addr & ~0xfff`.
- Code spans 14 pages (0–13 at S=0x190); data static region spans pages 0–3 (at D=0x4f4).

## 2. Runtime-write table (deliverable 1)

36 writes / 37 chunks after page splitting, from the v13 manifest + M1 patched `.cod` (byte-for-byte verified):

- 6 caves (cave_ext 202 B, cave_ske 116 B, keyex_tls 48 B, keyex_ssl 48 B, cave_ccs 25 B, cave_cke 161 B),
  split around the 11 loader-fixup operand holes so placeholder `ff ff` is never written into the cave.
- 17 code byte patches (entry splices, table switches, header maxStack/maxLocals bumps, getPriority stub,
  getConnectionState CBC/SHA256 arms).
- 2 data literal patches: SHA256 name @ data 0x3228, getPriority int[4] `{C027,C023,003C,002F}` @ 0x3264.
- **Data fixup tables are NOT in the runtime write table** (data ≥ 0x6c5a): the loader already used the stock
  module's tables; RAM staging must not overwrite the runtime-resolved table data.
- Pages touched at defaults: code pages **1, 2, 4, 5, 6, 7, 11, 12**; data page **3**.
  (cave_cke straddles code pages 11/12: 0xbe69..0xbe6f on page 11, 0xbe70.. on page 12.)
- **Precheck exceptions:** some write intervals cover stock loader-fixup operand bytes that are already resolved
  in RAM (so they differ from the stock `.cod` file bytes): `0x701d/0x701e` (CKE arm patch),
  `0x6264/0x627d/0x628f` (getPriority stub patch), and 11 stock WTLS fixup sites inside the cave_cke window
  (`0xbe6d, 0x73, 0x91, 0x96, 0x9c, 0xac, 0xbb, 0xc9, 0xd2, 0xf3, 0xbf08`). The table marks them per write in
  `stock_fixup_sites_inside`; the emitted plan excludes those bytes from prechecks.
- The gear: per-chunk record = `{kind, file_off, page, page_off, len, bytes}`; runtime address = calibrated
  page base + `page_off`.

## 3. Page markers (deliverable 2)

- 12-byte markers, 0xFF-free, **unique in the entire stock .cod**, outside all stock loader-fixup bytes and
  outside every patch/write window (so runtime bytes equal file bytes).
- 3 per page (primary + 2 fallbacks), every one has a **distinct first byte** across all pages
  (single byte-dispatch scan stub like 342's).
- Code pages 0–13: primary markers at `file_off` 0x0465, 0x1339, 0x2346, 0x3347, 0x4339, 0x5354, 0x6339,
  0x7343, 0x833f, 0x9339, 0xa33a, 0xb33a, 0xc33b, 0xced4.
- Data pages 0–3 (static data < initStaticData end 0x3676): primary at 0x0361, 0x0fd5, 0x1fd5, 0x2e80
  (page 3 marker is inside static literal data and clear of the two data patch windows).
- `staging_1098_scan_pat.json` is the drop-in 342-format `PAT` table (18 entries, OUT slots 0x100..0x188).
  The scan stub code itself (ARM range scan 0x40000000..0x48000000) is generic and can be copied from the
  342 `stage_scan.js` scanner; only the PAT list and post-calibration math change.

## 4. Resolved-fixup scan spec (deliverable 3)

`staging_1098_fixup_checklist.md` lists the **11** cave sites that are loader-resolved placeholders in the
M1 cave bytes (8 invokevirtual operands for DataBuffer readUnsignedByte ×4, readFully ×1, write(int) ×2,
write(byte[]) ×1; 3 classref loads for DataBuffer ×1, String ×2). For each site the checklist lists stock donor
use-sites of the **same member/classref** (the stock loader resolved their operands at boot). Device procedure:
read all donor candidates, verify identical 2 bytes, write those 2 bytes into the cave site after cave writes.
`staging_1098_fixup_checklist.json` also carries `donor_candidates` (first 4 used by emitted config).

Other cave dependencies are **already resolved inline** for 1098 (no runtime resolution needed): the
`invokestatic_lib` / `invokespecial_lib` / `new_lib` tokens in caves (e.g. TLSNoCopyByteArrayOutputStream
writeShort/writeByte, EC classes/routines) are real 1098 tokens from the M1 assembly; cave_ext has no `ff ff`
holes; keyex caves only contain ffffs inside `iipush` immediates (`ffffc027` etc., not fixups).

Note (offline patched-.cod path only): the M1 patched `.cod` still retains stock fixup-table entries pointing
inside cave_cke (the 11 WTLS sites above) — a loader of that `.cod` would overwrite cave bytes there. Irrelevant
for RAM staging; must be fixed only if a signed patched `.cod` install path ever appears.

## 5. Verify profile + stage skeletons (deliverables 4–5)

- `stage_verify_1098.js`: M1 acceptance = local ECDHE-RSA/ECDSA AES128-CBC-SHA256 (8464/8465) + CBC suites
  (8446/8447) return 200 and public Google/GitHub/Example/Wiki OK; GCM (8468/8469) is expected to FAIL on
  M1-only and pass after the M2 GCM port. Server acceptance signal unchanged: negotiated C027/C023/003C,
  `dig sha256 mac sha256 maclen 32 macok True vdmatch True`.
- `stage_scan_1098_pat_config.js` / `stage_cipher_1098_writes_config.js`: payload configs with placeholders for the
  342-specific primitives (`@@1098_TODO_LEAK@@` gadget/leak constants, KGSL driver offsets, syscall numbers,
  descriptor/TLB install sequence). The leak/gadget/driver constants **cannot** be derived offline and remain the
  device bring-up task on a 1098 handset.

## 6. Verification (offline)

`verify_staging_1098.py` → **115 PASS / 0 FAIL**:
- markers unique/0xFF-free and offset rule correct;
- random synthetic page bases + calibration recovers S=0x190/D=0x4f4 and marker pages;
- stock_old prechecks match simulated runtime stock bytes outside loader-fixup sites;
- all 11 fixup sites are `ff ff` in M1, donors share member/classref, all donor candidates are loader-resolved;
- simulated runtime bytes after writes + donor copies equal M1 patched `.cod` at every changed code/data site
  (mismatch = 0);
- every write-required page has a primary marker.

## 7. Device bring-up checklist (user decision 2026-12-27: offline-only for now, then reflash a non-342 test unit to stock 1098)

User answer to step 0 ("4 then 2"): continue **offline-only** work now (M2 GCM port, signing re-audit,
simulator/emulator exploration); later designate a **non-342 test 9900** and load stock 7.1.0.1098
(`9900M_PBr7.1.0_rel2940_PL5.1.0.705_A7.1.0.1098_Claro___Argentina.exe`) with a verified stock restore path
before any 1098 staging test. The working 342 phone is off-limits. No `0fca` USB device is attached now.

Hardware prerequisites still missing for device bring-up:
- a non-342 BB 9900 test unit (dedicated or reflashable) on stock 7.1.0.1098 (build 5.1.0.705);
- verified recovery path to the unit's original OS (stock autoloader / Windows chevka or Linux flash flow);
- 1098 browser→KGSL chain constants (object/vtable leak, code gadgets, KGSL ioctl offsets, syscall numbers,
  TLB/descriptor install sequence) — device-only derivation;
- on-device scan/baseline/encdec/snitrust/verify runtime sites (342 stage_scan/baseline/encdec/snitrust payload
  still hardcodes 342 offsets; our staging prep supplies the 1098 scan PAT + write table only).

1. Confirm a 1098 device is available for later bring-up (do not flash the working 342 phone without explicit go-ahead + restore path).
2. Bring up the browser→KGSL chain on 1098 (derive leak object/vtable/gadget constants and KGSL offsets).
3. Run scan stage with `PAT1098`; read OUT slots; `staging_1098_calibrate.py` → bases JSON; confirm S/D consistency.
4. Run `staging_1098_emit_plan.py` → plan; execute prechecks (skip stocks fixup sites), writes, donor copies,
   flush; beacon `st=600d0001`-style per sub-step.
5. Verify M1 probes; then re-run staging with the M2 patch table (auto-merged when `claude_1098_m2/` table exists)
   and verify GCM probes + public HTTPS.
6. Residuals from M1 READY: DigestFactory SHA256 registration, null EC public-key-algo cert path, handshake accept.

## 8. Open risks

- S/D shift may differ on 1098 (e.g. different module prelude size): solved by marker calibration; code pages
  may shift by one if S crosses a 4KB boundary for a given offset (table re-generated with calibrated `--S/--D`).
- Data runtime image copy semantics for 1098 unverified on device; data markers are inside static literal data so
  they should persist; fallbacks cover one bad page.
- 1098 exploit chain constants unknown (device-only); staging payload is ready behind that interface.
