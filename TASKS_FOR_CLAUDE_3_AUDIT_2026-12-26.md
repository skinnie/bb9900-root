# Task for Claude terminal #3 — independent semantic audit of current 1098 + 342 M2 offline artifacts

**Owner:** Claude #3 (offline, read-only; no phone, no `/tmp/opencode/web`, no live staging/device, no git push).
**Repo:** `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`
**Deliverable (create):** `astra_out_js/CLAUDE_AUDIT_CURRENT_BYTECODE_2026-12-26.md` (plus optional helper scripts under `astra_out_js/claude_audit/` only). Do not edit active files used by the 1098/M2 sessions.

## Why this task
Both pending patches passed CFI/stack/decoder checks yet a real semantic bug was found in 1098
`cave_ext`: tokens `08 0a 40 12 71` / `08 0a 40 2c 71` are `TLSUtilities.writeIntegerTwoBytes` /
`writeIntegerThreeBytes` (mod 0x0a cls 0x40 in `crypto_orig_sibs/net_rim_crypto-9.cod`, decompiled in
`/tmp/opencode/decall/net_rim_crypto-9.cod.d/decompiled/net_rim_crypto-9/.../TLSUtilities.java`), so
the current `cave_ext` emits 37 bytes with outer length 29 and malforms reneg/pointfmt. Main wants an
independent adversarial semantic audit of everything about to reach the device, not just stack checks.

## Scope / ground truth files (read-only)
- 1098 Phase-1 image validator: `astra_out_js/claude_1098/patch_image_1098.py`,
  `astra_out_js/claude_1098/validate_m1_1098.py`, `astra_out_js/claude_1098/tls1098_m1_patch_table_v10.json`,
  `astra_out_js/claude_1098/data_roundtrip_1098.py`, `astra_out_js/claude_1098/cave_stack_1098.py`.
- 1098 stock/patched modules: `crypto_orig_sibs/net_rim_crypto-10.cod` (baseline, 1098),
  `crypto_orig_sibs/net_rim_crypto-9.cod`, `crypto_orig_sibs/net_rim_crypto-2.cod`, `crypto_orig_sibs/net_rim_crypto.cod`.
- 1098 binaries used by the session: `opencode_work/claude_1098/net_rim_crypto-10_1098_code.bin`,
  `...data.bin`; 342 M2 tooling: `astra_out_js/claude_m2/`, `astra_out_js/claude_m2/code_candidate_v7.bin`,
  `astra_out_js/claude_m2/m2_candidate_v7_manifest.json`, `astra_out_js/claude_m2/m2_validate_v7.py`,
  base `/tmp/opencode/code_patched_cur.bin` + `/tmp/opencode/data_patched_cur.bin`.
- Decompiled sources for semantic cross-check (if present):
  `/tmp/opencode/decall/net_rim_crypto-9.cod.d/decompiled/`; coddec output
  `opencode_work/claude_1098/coddec_crypto10_output.txt`.

## Required audit checks
### A. 1098 Phase-1 patch image / caves (highest priority)
1. Run `patch_image_1098.py` / `validate_m1_1098.py` on the baseline and verify hashes/profile; then
   **independently** inspect emitted bytes, not just CFI/stack.
2. For every cave (`cave_ext`, `cave_ske`, `cave_keyex_tls/ssl`, `cave_ccs`, `cave_cke`):
   - decode and resolve every token/operand (`_lib` module/class/rout, `invokevirtual` short slots,
     `getfield`/`putfield`, `invokestatic`, `checkcast`/`instanceof`, fixup-form `01ffffxx`/`c2ffff`
     sites) against the real 1098 modules/decompiled sources.
   - simulate emitted bytes/lengths/arguments for semantic correctness (especially `cave_ext`:
     confirm the 2-byte/3-byte writer bug, find any other malformed fields; `cave_ske`/`cave_cke`
     DataBuffer read/write argument counts and values, EC constructor/method argument order, field
     numbers, and junction/return state; keyex normalization values/key=0x01 and jump-back stack;
     SKE/CKE switch target edits and maxStack/maxLocals bytes).
   - verify object/vtable slots and field indices against `net_rim_crypto-10`/decompiled classes,
     not just prior reports.
3. Verify data patch sites, member indices, classRef entries and net-zero reparse using an
   independent parser; check no live site was repurposed that is reachable on the M1/TLS path.
4. Check `cave_ext` SNI requirements: getter slot 39 on field 20 result type, exact extension
   wire format/length arithmetic, host bytes writer feasibility, and what Main's packed 3-byte
   suggestion would do for SNI (name_type+len, host bytes).
### B. 342 M2 V7 candidate audit
1. Verify `code_candidate_v7.bin` reproduces from `/tmp/opencode/code_patched_cur.bin` and matches
   manifest; check base data `/tmp/opencode/data_patched_cur.bin` hashes.
2. Audit the 28 patches semantically: routing caves (getConnectionState default redirects +
   GCM param block/MAC cave), conn-state trampolines/caves, GHASH/CTR crypto routine args/member
   slots, write/read split handlers (record header/framing, AAD seq/type/version/len, explicit
   nonce, tag compare, output buffer/stream calls, rejoin return values, alert path),
   readGcmTag/readGcmOpen and splice, keyex V7 trampoline/cave (C02F/C02B -> key 0x2f -> id1,
   stock key paths untouched), Stage B 16-byte in-place data patch `0x378` ordering.
3. Look for anything that passes decode/stack tests but is semantically wrong or device-unsafe
   (argument order/argc, field slots, signed/unsigned, lengths, resume points, exception paths).
### C. Verification infrastructure gaps
List checks that the existing validators lack (e.g., byte-stream simulation, extension parser,
record framing oracle) and propose exact minimum tests for Main/device.

## Deliverable format
Write `astra_out_js/CLAUDE_AUDIT_CURRENT_BYTECODE_2026-12-26.md`:
- Executive summary: PASS / BUGS FOUND (severity-ordered).
- Evidence per finding: file/offset/bytes/decompiled witness, why it is wrong, minimal fix.
- Confirmed-good checklist with exact evidence.
- Residual device-only unknowns clearly separated.
- Append a compact entry to `astra_out_js/AGENT_SYNC.md` when done.
No edits to active `astra_out_js/claude_1098/` or `astra_out_js/claude_m2/` tool files; helper scripts
go under `astra_out_js/claude_audit/`. No live/device actions. Report progress at checkpoints and
finish with concrete findings rather than generic observations.

## MAIN UPDATE 1 — 2026-12-26T07:25Z — audit accepted; task complete

Audit report accepted and committed; finding #1 (1098 `003C` RSA suite routed into EC CKE) was
relayed to 1098 as MAIN UPDATE 15 with the fix (003C -> key 0x03/id2 RSA; C027/C023 -> 0x01/id1
ECDHE). Findings #2/#3/#4 are documented for 1098's validator/scope notes. No further audit work
is requested now — stop here; Main will re-open this session if a re-audit of the fixed 1098 image
is needed.

## MAIN UPDATE 2 — 2026-12-26T15:15Z — write-path audit accepted with corrections; device test of #22/#23 revert; STOP

Main reviewed `astra_out_js/claude_audit/M2_WRITE_PATH_AUDIT_2026-12-26.md`.
- **Accepted as actionable lead:** M2 manifest patch 22 (header @`0x25f7`, 14B) targets
  `SSLCipherSuites.getSupportedCipherSuitesNoAnonymous` code-start `0x2605`, whose baseline
  `code_start-5` byte (`0x2600`) is `0x46 > 1` → compact 9-byte header at `0x25fc..0x2604`;
  writing 14B at `0x25f7` truly clobbers the preceding method tail `0x25f7..0x25fb`
  (`1e 01 c8 02 1b` → `1e 01 d7 5f 23`: call operand + `areturn` destroyed) while converting the
  header to hdr14. This is a real corruption and is being tested on-device next (full V7 minus
  manifest patches 22/23).
- **Corrections / false alarms:** the table rows claiming the same 9-byte overrun for manifest
  patches 21 (`0x7235`), 15 (`0x2782`), 13 (`0x5122`), and 17 (`0x5d07`) are **incorrect**:
  baseline `code_start-5` bytes for `TLSCipherSuites.addCipherSuite @0x7243`,
  `removeCipherSuite @0x2790`, `verifyCertCapabilities @0x5130`, and `write @0x5d15` are all
  `0x00 <= 1` → those methods already have genuine 14-byte headers at `code_start-14`. No spill.
- **Call-path claim not confirmed:** direct static-call token search in crypto-10 finds no callers
  of `SSLCipherSuites.getSupportedCipherSuites @0x25b8` or `…NoAnonymous @0x2605`; ClientHello's
  `getCipherSuites` resolves through `TLSCipherSuites/TLSCipherSuites.getPriority` (0x741d/0x28d6).
  The device test of #22/#23 revert will settle whether an external/indirect caller exists.

Audit task complete; no further offline work requested. Stop here (do not rearm watcher); Main will
reopen only if device evidence needs a new audit.
