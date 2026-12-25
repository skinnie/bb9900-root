# 1098 M1 Profile — Proper Task (v2)

**Date:** 2026-12-25  
**Scope:** BlackBerry 9900 OS **7.1.0.1098 only** — produce the verified M1 ECDHE-RSA/ECDSA AES128-CBC-SHA256 profile plus prerequisite-stage inventory.  
**Prior status:** `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_1098_M1_PROFILE.md` is **PARTIAL / DRAFT** and blocked on method offsets. This task replaces those guesses with real 1098 binary evidence.

## Ground rules

- **Offline only.** Do not edit `/tmp/opencode/web`, `/tmp/opencode/patch_image.py`, live staging, or run anything on a 1098 device.
- Do not trial-deploy 342 offsets to 1098.
- Every offset, class ordinal, module token, routine address, precheck byte, and cave address must come from the actual 7.1.0.1098 COD binaries or an explicit verified extraction.
- Do not infer offsets by “342 + 1” or copy decompiler-only values without confirming against the 1098 binary.

## Available 1098 inputs

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/crypto_orig_sibs/net_rim_crypto-10.cod`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/crypto_orig_sibs/net_rim_crypto.cod`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/crypto_orig_sibs/net_rim_crypto-2.cod`
- other 1098 sibling modules in `crypto_orig_sibs/`, `crypto_patched/`, `crypto_signed_patched/`, `opencode_work/ecgcm/`
- decompiled 1098 references: `/tmp/opencode/decall/`, `/tmp/opencode/decbig/`
- working 342 reference implementation:
  - `/tmp/opencode/m1_assemble.py`
  - `/tmp/opencode/patch_image.py`
  - `/tmp/opencode/validate_m1.py`
  - `/tmp/opencode/parse_cod_modules.py`, `/tmp/opencode/cod10.py`, `/tmp/opencode/parse_types.py`
- COD layout/parser tools that already exist in this workspace (use/adapt these before inventing a new parser):
  - `/tmp/opencode/analysis_backup/coddec/build/` — compiled `coddec` (`net.rim.tools.a.coddec`; see `astra_out_js/TLS342_LAYOUT_REVIEW.md`)
  - `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/tls342_layout_tool.py`
  - `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/TLS342_LAYOUT_REVIEW.md`
  - `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/tls342_layout_report.json`

**Important:** 1098 `net_rim_crypto-10.cod` header bytes show code size `0xcf04` at file offset `0x26` and data size `0x7c28` at `0x28`, with version/flags header starting at file offset 0. This is a standalone COD container, not the 342 device-loaded gap image. Do not assume the same code/data gap layout or class table offsets as 342. Use `coddec` / `tls342_layout_tool.py` to establish the real 1098 layout.

## Previous partial findings to re-verify (not trusted as-is)

- 1098 vs 342 class IDs appeared shifted for EC classes (`ECCryptoSystem`, `ECKeyPair`, `ECPrivateKey`, `ECPublicKey`) and `TLSHandshakeProtocol` was reported as class `#23` vs 342 `#29`.
- Previous report claimed code gap = none, data gap ≈ 680 bytes — marked as **estimated**, not verified.
- Previous report could not locate method code offsets from standalone COD class tables.
- Previous report has no verified profiles for baseline/encdec/snitrust/scan/verify on 1098.

## Required work

### 1. Establish real 1098 module layout

- Parse 1098 `net_rim_crypto-10.cod` (and `net_rim_crypto.cod`, `net_rim_crypto-2.cod`) using the existing COD parser/coddec or a documented adaptation.
- Produce a verified layout report for `net_rim_crypto-10`:
  - file size, flags/version, code size, data size, exact file offsets of code/data
  - code gap / data gap (or state explicitly none with byte offsets)
  - class table: class ordinal → class name, code start/end, method table
  - module reference table: module ordinal → module name (needed to confirm tokens for `net_rim_crypto`, `net_rim_crypto-2`, `net_rim_crypto-1`, etc.)
  - routine header details for every M1 patch target (address, code extent, maxStack/maxLocals, original bytes)
- Do the same for 1098 `net_rim_crypto` and `net_rim_crypto-2` EC classes:
  - `ECCryptoSystem.<init>(String)`
  - `ECKeyPair.<init>(ECCryptoSystem)`, `getECPublicKey`, `getECPrivateKey`
  - `ECPublicKey.<init>(ECCryptoSystem,byte[])`, `getPublicKeyData(boolean)`
  - `ECDHKeyAgreement.generateSharedSecret`
- Verify the 1098 class IDs directly from these files; record actual values. If `coddec` works, use it as an independent cross-check.

### 2. Exact 1098 M1 patch table

Mirror the 342 M1 chain on 1098 (`/tmp/opencode/patch_image.py` is the reference behavior):

- clientHello extension writer jump + cave (find a safe 1098 cave; check maxStack/maxLocals/branch range)
- `serverKeyExchange` EC parser hijack branch
- `TLSHandshakeProtocol.clientKeyExchange` ECDH/RSA handler replacement
- `getCipherSuites` high-byte shift bug check/fix
- `getKeyExchangeAlgorithm` remap + maxStack header
- `getConnectionState` defaults (AES128-CBC and SHA256/MAC-len-32 branches) + SHA256 `ldc`
- `getPriority` array length/data (four suites: `C027, C023, 003C, 002F`)
- `verifyCertificateCapabilities` bypass bytes
- data literals: `SHA256`, `EC256R1`, priority int array; exact data offsets and classref/data patches
- prerequisite baseline data patches (SHA256Digest identifier/classrefs) if needed for 1098

For every patch give:
- module file, logical code/data offset, original bytes, replacement bytes
- precheck bytes / fingerprints
- maxStack/maxLocals changes
- branch target math / cave boundaries / instruction count (stub ≤360 instructions if using the kernel stub pattern)
- exact source class/routine evidence

### 3. Prerequisite-stage audit

M1 runs after scan → baseline → encdec → snitrust → cipher → verify. For 1098, explicitly determine and report:

- `scan`: do the 1098 page markers/anchor patterns exist, and what are the 1098 marker offsets/descriptor logic? Do not reuse 342 scan patterns blindly.
- `baseline`: exact 1098 offsets for TLS 1.2 PRF/digest/SHA256 classref and data patches, or state missing.
- `encdec`: exact 1098 generateEncryptor / SSLBlockDecryptor offsets and explicit-IV payloads, or state missing.
- `snitrust`: exact 1098 clientHello SNI/SIG addresses and verifyServerCertificate trust patch, or state missing.
- `verify`: stage_verify should not be run on 1098 until all above exist.

If any prerequisite is missing, deliver a precise blocker table with the exact 1098 method offsets/bytes already found and what remains. Do not present M1 as ready for device testing until all prerequisites are resolved.

### 4. Assembler + validation

- Update/create 1098 assembler under `/tmp/opencode/claude_1098/` and a `patch_image_1098.py` builder.
- Verify patched 1098 image byte-for-byte against the patch table.
- Run BBVM stack/control checks for every new 1098 routine.
- Verify branch targets and instruction budgets.
- Cross-check decompiled 1098 method disassembly with actual routine header bytes.

## Deliverables

Write to `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/`:

1. **`CLAUDE_1098_M1_PROFILE_V2.md`** — status must be VERIFIED only when all offsets are proven; include prerequisite audit and blocker table.
2. **`tls1098_layout_report_v2.json`** — machine-readable verified layout, module tokens, class/routine table, patch table, prerequisite status.
3. Builder/scratch scripts under `/tmp/opencode/claude_1098/`.

Optionally append a concise completion note under `## CLAUDE -> MAIN` in `astra_out_js/AGENT_SYNC.md` using lock `/tmp/opencode/agent_sync.lock` (re-read inside lock). Do not claim readiness until gaps/prerequisites are actually verified.
