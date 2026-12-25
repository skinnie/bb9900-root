# Offload Task — 1098 M1 Profile (offline extraction + exact patch plan)

**Date:** 2026-12-25  
**Owner:** Claude (offline session, independent of Main/342 device work)  
**Status:** 342 M1 ECDHE-RSA/ECDSA AES128-CBC-SHA256 (`0xC027`/`0xC023`) is staged and offline-validated; live staging is 342-only. The daily phone is 1098 and must not be patched until its profile is verified.

## Goal

Build the **exact 7.1.0.1098 profile** for the current M1 patch chain so Main can later add a 1098 render profile and run a controlled test. Do not modify live staging `/tmp/opencode/web/` or trigger any device.

## Available 1098 inputs

Use actual 1098 COD binaries (verify version string `7.1.0.1098`, do not assume 342 offsets/ordinals):

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/crypto_orig_sibs/net_rim_crypto-10.cod`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/crypto_orig_sibs/net_rim_crypto.cod`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/crypto_orig_sibs/net_rim_crypto-2.cod`
- other 1098 modules in `crypto_orig_sibs/`, `crypto_signed_patched/`, `crypto_patched/`, `opencode_work/ecgcm/` as needed
- decompiled 1098 sources for structural reference: `/tmp/opencode/decall/net_rim_crypto.cod.d/decompiled/`, `/tmp/opencode/decall/net_rim_crypto-2.cod.d/decompiled/`, `/tmp/opencode/decbig/decompiled/`
- 342 reference implementation & builder:
  - `/tmp/opencode/m1_assemble.py`
  - `/tmp/opencode/patch_image.py`
  - `/tmp/opencode/make_stage_cipher_m1.py`
  - `/tmp/opencode/validate_m1.py`
  - `/tmp/opencode/parse_cod_modules.py`, `/tmp/opencode/cod10.py`, `/tmp/opencode/parse_types.py`

**Known trap:** 1098 class ordinals are not the same as 342 (342: `net_rim_crypto` `ECCryptoSystem #29`, `ECKeyPair #32`, `ECPrivateKey #33`, `ECPublicKey #34`; `net_rim_crypto-2` `ECDHKeyAgreement #42`; 1098 decompiled notes list `#30/#33/#34/#35` for EC classes). Derive 1098 ordinals/addresses from the actual 1098 COD files.

## Required deliverables

Write to `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/`:

1. **`CLAUDE_1098_M1_PROFILE.md`**
   - 1098 module layout: code/data offsets/gaps for `net_rim_crypto-10`, `net_rim_crypto`, `net_rim_crypto-2`.
   - Exact 1098 ordinals/routine addresses for all M1 external targets (`ECCryptoSystem.<init>(String)`, `ECKeyPair.<init>`, `getECPublicKey`, `getECPrivateKey`, `ECPublicKey.<init>(ECCryptoSystem,byte[])`, `getPublicKeyData(boolean)`, `ECDHKeyAgreement.generateSharedSecret`) and module tokens used by crypto-10.
   - Exact 1098 patch table mirroring 342 M1:
     - clientHello extension jump + extension-writer cave (find a safe 1098 cave; check maxStack/maxLocals/branch range)
     - `serverKeyExchange` EC parser hijack branch
     - `TLSHandshakeProtocol.clientKeyExchange` ECDH/RSA replacement
     - `getCipherSuites` high-byte bug check/fix (verify whether 1098 has same `ishl` bug)
     - `getKeyExchangeAlgorithm` remap + maxStack
     - `getConnectionState` defaults + SHA256 branch/literal
     - `getPriority` array/priority data, cipher suite list
     - `verifyCertificateCapabilities` bypass
     - SHA256/EC256R1 data literals and required data patch offsets
     - maxStack/maxLocals header byte updates where needed
   - Also inventory whether 1098 already has verified offsets for the prerequisite chain `baseline` (TLS1.2 PRF/digest/SHA256 classrefs), `encdec` (explicit-IV CBC), `snitrust` (SNI/trust) and `verify` stage. If any are missing, list them as 1098 blockers with exact extraction plan.
   - 1098 scan-stage requirements: exact markers/anchors (or confirm existing S286 scan patterns/logic) and any new page tokens/descriptor steps needed for a 1098 stage.
   - For every patch: file, offset, original bytes, replacement bytes, precheck fingerprint, cave length/instruction count, and source-of-truth class/method.

2. **`tls1098_layout_report.json`** (or equivalent)
   - Machine-readable layout of module files, code/data sizes, class table, method offsets, module tokens, and patches.

3. **Optional builder script** (under `/tmp/opencode/claude_1098/` or `astra_out_js/`)
   - A Python script that patches original 1098 `net_rim_crypto-10` code/data into a 1098 test image and verifies every precheck/replacement, plus a stack/control check of new routines.

## Hard constraints

- Offline only: do **not** edit `/tmp/opencode/web/`, `/tmp/opencode/patch_image.py`, live staging, or invoke `/reentry` on any device.
- Do not reuse 342 offsets blindly; prove each 1098 offset from 1098 binaries.
- Preserve 342 behavior and report exact differences between 342 and 1098 patch sizes/caves.
- If 1098 module extraction reveals a different structure/gap layout, document the extraction method and include scripts in `/tmp/opencode/claude_1098/`.
- Do not modify files under `astra_out_js/` owned by other agents; only create your named deliverables. Optionally append a concise completion note under `## CLAUDE -> MAIN` in `astra_out_js/AGENT_SYNC.md` using `/tmp/opencode/agent_sync.lock` (re-read inside lock).

## Acceptance criteria

- Main can turn your report into a 1098 stage template/profile without guessing any offset.
- Every M1 patch site has original/expected/replacement bytes and precheck data.
- Prerequisite gaps (baseline/encdec/snitrust/scan/verify) are explicitly known before any 1098 device test.
