# Handoff / task file — 1098 workstream (BB 9900 OS 7.1.0.1098)

Date: 2026-12-27
Repo: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`
Branch: `main` (check `git status` / `git log -1` first)
Rules: read `rules.md` (phone/browser instructions first in bold yellow with exact URL; one USB agent at a time; commit/push reviewed work; no secrets/device-private files).

## User directive (read first)

The user wants **another session dedicated to hammering the 1098 target**.
- End goal unchanged: real system-wide TLS 1.2/HTTPS on BB 9900 OS 7.1.0.1098 (Browser/email/Java, no proxy), persistent ideally via patched OS.
- The prior "patched OS is blocked" conclusion is the **current status, not accepted as final impossibility**. The user is not convinced it is impossible and is willing to use a **PC-hosted server plus numerous clicks** if needed.
- Do not stop at "blocked" without either a hardware-tested failure or a concrete missing dependency. Document every hypothesis, test, and result.
- Priority order remains: (1) patched OS / persistent 1098, (2) easy re-entry ideally on-device (PC-based `/reentry` acceptable interim), (3) only if both fail, other directions (`docs/NEW_BROWSER_REQUISITES_BBOS71.md`).

## Safety / operational constraints

- The working **342 phone** (`192.168.1.68`, V12 M1+M2 working) is in active use and must not be broken. **Do not flash 1098 onto it without explicit user go-ahead and a verified recovery path.**
- Prefer a separate 1098 device/unit. Confirm with the user how 1098 hardware/OS will be made available before any flash.
- Never flash OS/SFI/module-store without explicit user go-ahead. Have stock restore ready (stock 342 autoloader `autoloader_9900_for_chevka.exe` / Windows chevka; Linux flash tooling exists).
- Only one agent/process may talk to USB at a time. Phone can enumerate as `0fca:8004` (handheld/JavaLoader), `0fca:0001` (BootROM / red LED after failed boot), or other loader modes.
- Do not commit private keys, device secrets, `boldhttps.bin`, or large firmware/autoloader blobs (check `.gitignore`).

## Current 342 state (context — do not disturb)

- 342 works end-to-end with M1+M2 V12 (`astra_out_js/claude_m2/code_candidate_v12.bin`, sha256 `595b0a7a751328d982848f9608a2aec6b4671222620510fcaeae6ea169b191eb`; template `astra_out_js/claude_m2/stage_cipher_v12_stageB.js`).
- Host re-entry kit: `reentry/start.sh` (port 8080 + local TLS test servers 8443-8469/9464). Verified fresh-boot run R0823061 all probes pass.
- On-device app prototype: `apps/reentry/` -> `apps/reentry/prebuilt/reentry.cod`. Just installed over USB with all 7 sub-CODs (the loader `jl_load_cod.py` was fixed today to load every sub-COD in the zip in one JavaLoader session; previously only part 0 was sent and the icon did not appear). Device was rebooting for icon test at handoff time.
- Host `192.168.1.75`, phone `192.168.1.68`. Recent log: `astra_out_js/AGENT_SYNC.md` tail; handoff `HANDOFF_NEXT_SESSION.md`.

## 1098 ground truth (verified/offline so far)

### Offline M1 TLS 1.2 profile — READY (not installed; signature still stale)
- Patched `.cod`: `astra_out_js/claude_1098/crypto-10_1098_M1_patched.cod`
  - sha256 `be26487a26b0c5b91d772a1273c45d8d28cf8047ae1f7d2a59fd81548b27070e`
  - stock sha256 `13a28e8902761cbe1b2987d6b70d0901efb0f207724b2b8069a76d2e6e200d04`
  - Layout: 44 header + 52996 code + 31784 data + 680 trailing signature = 85504 B; size-neutral.
- Validator: `astra_out_js/claude_1098/validate_m1_1098.py` -> 88/88 PASS (Claude + Main independent runs).
- Authoritative patch spec: `astra_out_js/claude_1098/tls1098_m1_patch_table_v13_FINAL.json`
  - 6 caves, 17 code byte-patches, 2 data literal patches, net-zero fixup repoints.
  - Features: trust bypass; offers C027/C023/003C (+002F fallback); SNI (`DataBuffer.writeStringBytes` slot30); EC ServerKeyExchange (cave_ske) + ClientKeyExchange (cave_cke); ChangeCipherSpec; AES128-CBC + HMAC-SHA256; getPriority array `{C027,C023,003C,002F}`.
- Cave/fixup state: size-neutral solution uses dead WTLS sites + classCodeFixups repoints; String/DataBuffer classrefs are fixups (not inline `b9 01 xx`); all tokens resolved. Key files: `cave_*_1098.json`, `emit_*_1098.py`, `data_roundtrip_1098.py`, `m1_assemble_1098_v6.py`, `patch_image_1098.py`, `tls1098_layout_full.json` (all in `astra_out_js/claude_1098/`, with some copies under `astra_out_js/` and `opencode_work/claude_1098/`).
- READY report: `astra_out_js/claude_1098/CLAUDE_1098_M1_READY_2026-12-26.md`. Note: earlier `*_V9.md` reports are historical and were superseded by V13; do not treat V9 "NOT READY" as current.
- Device-only residuals (not verified on 1098 hardware):
  1. `DigestFactory.getInstance("SHA256")` registered on 1098 (HMAC-SHA256 name lookup; class is in sibling crypto-3 on 342).
  2. null `getPublicKeyAlgorithm(C027/C023/003C)` cert path (non-fatal on 342; confirm on 1098).
  3. Actual negotiation / full handshake acceptance.
  4. `arrayinit type5` data-offset = `.cod-data` identity frame (proven for `ldc`, inferred for `arrayinit`; no 1098 hardware check yet).
- The patched `.cod` is a **patch source/spec only — not installable** (680 B signature is stale).

### 1098 RAM staging / exploit — NOT BUILT
See `astra_out_js/claude_1098_re4/1098_STAGING_PLAN_2026-12-26.md` and `astra_out_js/CLAUDE_1098_PHASE3_INTEGRATION_2026-12-26.md`.
- 342's `/reentry` chain = browser JavaScriptCore `Array.prototype.sort` UAF/type-confusion -> userspace arb R/W -> KGSL `/dev/graphics/driver` native ARM stub -> kernel R/W -> writes patches into already-loaded `net_rim_crypto-10` pages. Success beacon `st=600d0001`; ephemeral per boot. PC server + clicks is exactly this model (user accepts it).
- Everything hardcoded for 342 must be re-derived for 1098: object/vtable constants (342 `0xd4b724`), leak field offsets, code-gadget signatures/addresses, KGSL ioctl/syscall offsets, stub layout.
- Need 1098 `scan` stage: find `net_rim_crypto-10` module + code/data sub-section runtime bases (page split/layout differs; derive origins/markers from 1098 `.cod` offline, runtime bases on device).
- Translate v13 manifest entries to runtime writes: `base(section) + (cod_off - section_origin)`, with precheck bytes before writes; mirror 342 stub assembler pattern (`src/tls_patch/`, `reentry/web/templates/stage_*.js`).
- Critical risk: cave code contains load-time fixups (classref/routine/member) that stock module already resolved from stock tables. Post-load RAM patching cannot re-trigger resolution — cave operands must be resolved at scan time on the 1098 device (String/DataBuffer classrefs, EC classes, `DataBuffer.writeStringBytes` slot30, IntHashtable get/checkcast, etc.). 342 solved this; 1098 values must be extracted on-device.
- Cache coherency / marker prechecks / stability patterns from 342 apply.

### 1098 M2 / GCM — NOT PORTED
- On 342, M1 CBC alone was not enough for modern hosts; M2 V12 GCM fix made system-wide TLS 1.2 work. Real 1098 system-wide goal needs the equivalent M2 GCM work ported to 1098 (source: `astra_out_js/claude_m2/m2_build_v12.py`, `m2_validate_v12.py`, `code_candidate_v12.bin`, `stage_cipher_v12_stageB.js`, `M2_V12_GCM_KEYMATERIAL_2026-12-27.md`, plus `reentry/web/templates/`).
- Port needs 1098 `net_rim_crypto-10` offsets/method layout/tokens; much can start offline from the 1098 `.cod` + existing 1098 layout JSONs.

### Signing / patched OS — prior findings (contested by user; re-test, don't assume final)
- Patched `.cod` signature: 680 B = 5 × 136 B records (keyIds `0x33`, `RCR`, `RBB`, `RCI`, `RRT` at file offsets 84824/84960/85096/85232/85368). Prior analysis (`astra_out_js/claude_1098/SIGNING_PATH_2026-12-26.md`) says strict RSA-1024 PKCS#1 v1.5 + SHA-1 against RIM public keys baked into firmware; dummy/forged signatures rejected (`0x6f` / `no sig from 0x545252`); RIM private keys unavailable; offline re-sign judged infeasible. `forge_cod_sig.py` produces invalid random sigs.
- Prior hardware tests (on 5.1.0.276 / 7.1.0.342 chain, see `CONCLUSIONS_2026-12-18.md`, `bootchain-verification.md`, `docs/PERSISTENCE_ROADMAP.md`):
  - Flashed patched SFI group `[0x191..0x198]` with CRC/patch verified readback -> boot rejected (red LED, stayed `0fca:0001`). Functions patched: `validate_code`, `hash_verify_loop`, `Ce_CodeSigning_verify`, secure-API gate.
  - Unsigned `LDRAppend` RAM image rejected by BootROM; no NAND writes.
  - JVM re-verifies COD signatures on every load including boot; stale/dummy sigs fail; no persistent verified flag; RRT/AppManager auto-start signature gate; NVS 0x32 is clock/time offset not signing policy; `/store` persistence does not bypass module verification.
  - Boot-time SFI verification appears to be BootROM/early boot chain; 5.1 and 1098 SFI share header layout (1098 metadata pointers `0x5C4798/0x5C47D0/0x5C47F0`; counts `0x00170045/0x000801a6`; 69 hash records).
- Files: `CONCLUSIONS_2026-12-18.md`, `bootchain-verification.md`, `docs/PERSISTENCE_ROADMAP.md`, `astra_out_js/CLAUDE_RRT_PERSISTENCE_ANALYSIS.md`, `astra_out_js/CLAUDE_COD_VERIFIER_REVIEW.md`, `astra_out_js/CLAUDE_PERSISTENCE_SETTINGS.md`, `astra_out_js/CLAUDE_BOOT_DATA_CONSUMERS.md`, `astra_out_js/claude_1098/SIGNING_PATH_2026-12-26.md`.
- User wants this route hammered further. Candidate lines to examine (all need evidence, recovery, and user go-ahead before device writes):
  - BootROM/SFI verifier parser edge cases (e.g. zeroing/altering the 56-byte blob/root-hash region or counts `0x2B4/0x2B8`, hash table records, signed-region coverage, vacuous/empty sets, not-signed/forced-signed paths, record length/count arithmetic) — earlier test only tested one straightforward patch set on 5.1.0.276.
  - 1098-specific SFI layout/records and 5.1.0.705 differences vs 5.1.0.276.
  - COD/module loader verification bypass at runtime or boot via exploit, policy flags (`ctx+0x64/0x6C/0x70`), RRT gate, module-store/index manipulation, genuine-signature reuse/downgrade/confusion, loader flashed-module path.
  - BootROM read/dump/reverse (channel1 opcodes, eMMC BOOT partitions) to understand the actual verifier; 2014 PSIRT 000036557 parser flaw.
  - Any tethered/PC-assisted boot path (user accepts PC server + clicks; a PC-tethered staging each boot is also acceptable interim).
- Do not rerun `forge_cod_sig.py` as a signing solution unless testing a new hypothesis; keep it as a known-rejected datapoint.

### New leads from `stanw47/Blackberry-9930-Research` (user-provided, 2026-12-27)
Repo: `https://github.com/stanw47/Blackberry-9930-Research` (cloned at `/tmp/opencode/bb9930research`; also local copies in repo under `external_refs/Blackberry-9930-Research/` and `bb9930-research/`). Target is a Bold **9930** on **7.1.0.1066 / 5.1.0.699** — addresses/offsets differ from 9900 1098/5.1.0.705, but the mechanisms and notes are directly relevant and should be read before re-testing the "blocked" conclusion:
- `notes/session18-jvm-secure-flag-and-signing-gate.md`: on 9930, the gate is persistent property id `0x32` ("JVM secure"): `secure = (prop 0x32 != 0) || (ctx+0x6C != 0)`; when `secure == 0`, `Ce_CodeSigning_verify` accepts unsigned modules without a valid signature. The Nessus debug dispatcher command `0x3C`/`0x3D` sets `ctx+0x6C`. This **conflicts with our 9900 342 note that NVS tag 0x32 was a clock/time offset** — likely property-id vs NVS-tag confusion or build difference. Resolve on 1098 firmware: locate `Ce_CodeSigning_verify` / property read `0x32`, verify whether clearing it disables signature enforcement, and find a write primitive (property API, debug command, loader/NVS path).
- `notes/session29-loader-cfp-verify-decision.md`, `session23-loader-flash-capability.md`, `session27-loader-usb-protocol.md`, `session30-psirt-tethered-boot-flaw.md`: Loader.exe/RIM_CFP RAM commands (`CMD_WRITE_RAM*`, `CMD_EXECUTE_RAM`), host-side OS verify decision (`0x5e0f60`; caller flag / insecure mode `3`), PSIRT 000036557 tethered-boot flaw (load modified kernel/tethered boot), boot auth/hash as pluggable OSBL interface, `Ce_CodeSigning_verify` in SFI. This is a concrete alternative to prior SFI flash-only attempts and matches user's "PC server + clicks is fine".
- `notes/session28-sfi-boot-elf-loader.md`, `session31-live-device-and-cod-signature-format.md`, `session32-decompiling-cldc-signing-gate.md`, `session33-jvm-linktime-secure-api-enforcement.md`, `session34-jvm-runtime-access-control.md`, `session35-cod-classdef-format-and-access-control-map.md`: SFI boot ELF loader checks structure and verifies through an indirect callback; COD signature format; link-time `secureIndex` API gate (unsigned module cannot statically reference classes with `secureIndex != 255`; confirmed today on our 342 when `BrowserSession` caused "attempts to access a secure API" VerifyError); runtime member-level access control/trust prompts; `coddec --secure` dumper.
- `notes/session25-javaloader-working.md`, `session26-sachesi-and-bbos7-autoloader-research.md`, `session36-sfi-controlled-access-verify.md`, `session39-bootrom-win-bringup-and-ram-write-probe.md`, `session40-linux-on-9930-cve-prior-art-leads.md` and `tools/bb_jl*.py`, `tools/bblink.py`, `experiments/` (autostart/JVM probes) are more leads/tooling.

## Existing devices/images/tooling

- Stock 1098 OS autoloader present in repo root:
  `9900M_PBr7.1.0_rel2940_PL5.1.0.705_A7.1.0.1098_Claro___Argentina.exe`
- 1098 layout/data:
  - `astra_out_js/claude_1098/tls1098_layout_full.json`
  - `astra_out_js/tls1098_layout_report_v2.json`
  - `astra_out_js/claude_1098_re4/1098_STAGING_PLAN_2026-12-26.md`, `verify_phase3.py`, `phase3_patch_records.json`
- 1098 profile tools: see files in `astra_out_js/claude_1098/` (55 files): `patch_image_1098.py`, `validate_m1_1098.py`, `data_roundtrip_1098.py`, `emit_ske_1098.py`, `emit_cke_1098.py`, `emit_handlers_1098.py`, `emit_ext.py`, `m1_assemble_1098_v6.py`, `cave_*_1098.json`, `cave_stack_1098.py`, `tls1098_m1_patch_table_v13_FINAL.json`, `CLAUDE_1098_M1_READY_2026-12-26.md`, `SIGNING_PATH_2026-12-26.md`.
- USB/flash tools:
  - `jl_load_cod.py` — raw JavaLoader USB COD loader; updated 2026-12-27 to load **all sub-CODs** from a zip-wrapped `.cod` in one session (necessary for multi-part/CBAC apps). Works when `bjavaloader` fails with OS 0.0.0.0. Usage: `python3 jl_load_cod.py <file.cod>`; requires `0fca:8004`.
  - `bb_flash_linux.py`, `bb_ldr_flash.py`, `bb_ldr_group.py`, `bb_ldr_group.py` docs in `CONCLUSIONS_2026-12-18.md`; `autoloader_patched_v*.exe` experiments (unproven; Windows-only, not verified to boot); `sfi_extract/`, `bootrom_*.py`.
  - 342 Java ME toolchain paths in `apps/reentry/build.sh` / `apps/tlstest/build.sh` (JDK8 `/media/skinnie/.../dev-toolchain/jdk8u504-b01`, BB5 SDK `gmaps-bb/mgmaps142/sdk/bb5`, ProGuard 6.2.2, BC J2ME 1.70).
- 342 staging server/template source: `reentry/web/dyn_server_v2.py`, `reentry/web/templates/stage_*.js`, `reentry/start.sh`; older `src/tls_patch/` snapshot. `reentry/web/templates/stage_cipher.js` currently is V12.

## What to do next (suggested order for the 1098 session)

0. **Confirm hardware plan with user**: separate 1098 device or reflash a test unit to 7.1.0.1098? Is the existing 342 phone off-limits? Establish recovery path first. Record device build via USB.
1. **Read the minimum context**: this file, `rules.md`, `docs/PERSISTENCE_ROADMAP.md`, `CLAUDE_1098_M1_READY_2026-12-26.md`, `1098_STAGING_PLAN_2026-12-26.md`, `SIGNING_PATH_2026-12-26.md`, `CONCLUSIONS_2026-12-18.md`; inspect `git log -3`.
2. **Offline 1098 prep (can run in parallel with getting hardware)**:
   - Build the §6 prep list from `1098_STAGING_PLAN`: parameterized runtime-write table from v13 manifest (section + delta), 1098 code/data page origins + candidate 8-16 B unique markers, resolved-fixup checklist/spec, 1098 verify stage/test server plan, 1098 stage skeletons (PC-hosted server is fine).
   - Port M2 V12 GCM from 342 to 1098 offline (locate 1098 methods/offsets; validate byte-level; produce patch table + validator).
   - Re-audit patched-OS/signing route with concrete experiments per above; write evidence-backed result; do not hand-wave.
3. **Device 1098 bring-up**:
   - Verify stock 1098 works; confirm USB tooling (`lsusb`, `0fca:8004`, JavaLoader).
   - Check whether the 342 browser UAF/KGSL exploit chain exists on 1098; re-derive leak constants/gadgets/driver offsets on 1098; build 1098 scan stage locating `net_rim_crypto-10` + section bases and resolved cave operands.
   - Stage the size-neutral M1 profile into RAM (never write stock module store unless a validated persistence path exists); validate handshakes/probes; then M2 GCM.
   - If pursuing patched OS: only with user go-ahead, one variable per test, CRC-verified restore image ready, document every boot result.
4. **Log + deliverables**:
   - Append timestamped (UTC) entries to `astra_out_js/AGENT_SYNC.md`.
   - Write a report at `astra_out_js/1098_NEXT_SESSION_REPORT.md` (or update `docs/PERSISTENCE_ROADMAP.md` when a milestone is proven): experiments, evidence, current blockers, next hypotheses, progress % per workstream and ETA (rule 5).
   - Commit and push reviewed results/code/docs to `main` (rule 6). Keep `HANDOFF_NEXT_SESSION.md` / `STATUS.md` current.

## Completion criteria for this task

- A 1098 unit/emulator path identified and verified, OR a precise list of hardware/OS prerequisites still missing.
- Offline 1098 staging artifacts + M2 GCM port built/validated (or an evidenced blocker).
- Device-tested 1098 TLS 1.2 result (M1 first, then GCM) with beacons and handshake capture.
- Patched-OS/signing hypotheses tested with documented pass/fail evidence and exact next steps; no unexplained "impossible".
