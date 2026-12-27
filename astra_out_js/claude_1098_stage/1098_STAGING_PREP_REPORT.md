# 1098 offline staging prep — report (2026-12-27, updated with M1+M2 target)

Scope: offline prep of the 1098 RAM-staging payload (staging plan §6). Two targets are generated:
**M1+M2 combined** (default, layered on `astra_out_js/claude_1098_m2/crypto-10_1098_M1M2_patched.cod`,
sha256 `eea307e4…7892`, builder/validator 53/53 PASS) and **M1-only** (`*_m1_*` files, base
`crypto-10_1098_M1_patched.cod`, sha256 `be26487a…070e`). All offline/read-only on inputs; no device.

## Artifacts (under `astra_out_js/claude_1098_stage/`)

| file | M1+M2 (default) | M1-only |
|---|---|---|
| runtime write table | `staging_1098_runtime_writes.json` — 62 writes / 63 page chunks | `staging_1098_m1_runtime_writes.json` — 28 / 29 |
| fixup hole checklist | `staging_1098_fixup_checklist.json/.md` — 31 holes (11 M1 width 2 + 17 M2 arraycopy width 4 + 3 M2 write/read width 2) | `staging_1098_m1_fixup_checklist.json/.md` — 11 holes |
| page markers / origins | `staging_1098_markers.json` | `staging_1098_m1_markers.json` |
| scan PAT (342 format) | `staging_1098_scan_pat.json` (18 primary markers, slots 0x100..0x188) | `staging_1098_m1_scan_pat.json` |
| scripts | `staging_1098_build.py` (`--target m1m2|m1`, `--S`, `--D`, `--suffix`), `staging_1098_calibrate.py`, `staging_1098_emit_plan.py`, `emit_1098_stage_skeletons.py`, `verify_staging_1098.py` | same, `--target m1 --suffix m1_` |
| JS configs | `stage_scan_1098_pat_config.js`, `stage_cipher_1098_writes_config.js` | regenerate with `--target m1 --suffix m1_` |
| verify profile | `stage_verify_1098.js` | same |

Both targets verified by `verify_staging_1098.py [--suffix m1_]`: **116/116 PASS, 0 FAIL** each.

## 1. Runtime mapping (calibrated on device)

```
code: runtime_addr(code_off) = page_base[(code_off + S) >> 12] + ((code_off + S) & 0xfff)
data: runtime_addr(data_off) = data_page_base[(data_off + D) >> 12] + ((data_off + D) & 0xfff)
```
Page k holds file offsets `[k*0x1000 − SHIFT, (k+1)*0x1000 − SHIFT)`. Defaults S=0x190, D=0x4f4
(342-verified). **Calibrate on 1098**: `SHIFT = ((found_addr & 0xfff) − (marker_file_off & 0xfff)) & 0xfff`;
all code markers must agree on S, data markers on D; page base = `found_addr & ~0xfff`. If S/D differ,
regenerate tables with `staging_1098_build.py --S <hex> --D <hex>` and re-emit plan/config.

## 2. Runtime write table

Generated as the final-state diff stock → target `.cod`, **excluding loader-only data fixup tables**
(data offsets ≥ 24150 / 0x5e56: routine/static/virtual/classCode fixup tables are never written in RAM).
Pages touched (defaults S/D): code **1, 2, 4, 5, 6, 7, 11, 12**; data **3** (literal patches @0x3228/0x3264).
Write list splits around every fixup hole and at 4KB runtime page boundaries. Each write records
`stock_old` (precheck), `new`, page chunks, and `stock_fixup_sites_inside` (stock-loader-resolved bytes
whose runtime values differ from the stock `.cod`; precheck must skip those exact `width` bytes).
M1+M2: 62 writes / 63 chunks; M1: 28 writes / 29 chunks.

## 3. Page markers / scan PAT

12-byte markers, 0xFF-free, unique in the whole stock `.cod`, outside all stock loader-fixup bytes and
outside all write windows of the target, 3 per page (primary + 2 fallbacks), every marker has a distinct
first byte. Code pages 0–13 and static-data pages 0–3 (data markers clear of the literal patch windows).
`staging_1098_scan_pat.json` is the drop-in 342-format PAT list; the scan stub itself (ARM byte scan
0x40000000..0x48000000) is generic. `stage_scan_1098_pat_config.js` has the PAT plus `calibrate1098()`.

## 4. Fixup-hole checklist (critical for post-load RAM staging)

Placeholders left in the final `.cod` inside modified ranges that the real loader would resolve:
- **M1 (11, width 2)**: 8 invokevirtual operands (`readUnsignedByte`×4, `readFully`×1, `write(int)`×2,
  `write(byte[])`×1) + 3 classref loads (`DataBuffer`×1, `String`×2).
- **M2 (20)**: 17 `System.arraycopy` placeholders `08 ff ff ff ff` (staticRoutineFixups member 7, width 4),
  2 `write` invokevirtual placeholders (member 105, width 2), 1 `read` invokevirtual placeholder
  (member 92, width 2).
For each hole the checklist lists stock donor use-sites of the **same member/classref** (verified same
ref/cref, same width, stock bytes are placeholders). Staging procedure: **read all donor candidate
operands first (before any write; candidates must agree)** → prechecks → writes → write donor values
into holes → flush pages. `staging_1098_emit_plan.py` emits this order explicitly
(`donor_reads`, `prechecks`, `writes`, `donor_writes`, `flush_page_bases`).

Note (offline patched-.cod path only): the patched `.cod` may still carry stock fixup-table entries inside
overwritten regions (e.g. M1 cave_cke WTLS sites); a real loader load of the patched `.cod` would
overwrite cave bytes there. Irrelevant for RAM staging.

## 5. Verify profile / stage skeleton

`stage_verify_1098.js`: M1 acceptance = local ECDHE-RSA/ECDSA AES128-CBC-SHA256 (8464/8465) + CBC
(8446/8447) 200 and public Google/GitHub/Example/Wiki OK; GCM probes (8468/8469) expected ERR before M2
and OK after combined M1M2. Server signal: negotiated C027/C023/003C, `dig sha256 mac sha256 maclen 32
macok True vdmatch True`. `stage_cipher_1098_writes_config.js` carries tokenized writes/prechecks/donor
holes (`@@CP<n>@@`, `@@DP<n>@@`); the 342-specific primitives (browser leak/gadgets, KGSL driver offsets,
syscall numbers, descriptor/TLB sequence) remain `@@1098_TODO_LEAK@@` device bring-up work.

## 6. Verification

`verify_staging_1098.py` (both targets, **116 PASS / 0 FAIL** each): marker uniqueness/offset rules;
random page bases calibrate back to S/D; prechecks match simulated runtime stock bytes (skipping
loader-resolved exception bytes); all holes are `ff`×width in final cod with valid same-member stock
donors resolved before writes; simulated runtime memory after donor reads + writes + donor copies equals
the final patched `.cod` at every changed code/data site (excluding loader-only data tables); every
write-required page has a primary marker; PAT first bytes distinct.

## 7. Hardware plan (user decision 2026-12-27: "4 then 2")

Continue **offline-only** for now; later designate a **non-342 test 9900** and load stock 7.1.0.1098
(`9900M_PBr7.1.0_rel2940_PL5.1.0.705_A7.1.0.1098_Claro___Argentina.exe`) with a verified stock restore
path before any 1098 staging test. The working 342 phone is off-limits. No `0fca` USB device attached now.

Remaining hardware prerequisites: dedicated/reflashable 9900 test unit; verified recovery path; 1098
browser→KGSL chain constants (leak object/vtable, gadgets, KGSL ioctl/syscall offsets, TLB descriptor
install) — device-only; on-device scan/baseline/encdec/snitrust runtime sites.

## 8. Open risks

- S/D may differ on 1098 (calibration handles it; regenerate with `--S/--D` if so).
- Data runtime image copy semantics for 1098 unverified on device (fallback markers mitigate).
- 1098 exploit primitives device-only; M2 execution/oracles validated offline via BBVM only.
