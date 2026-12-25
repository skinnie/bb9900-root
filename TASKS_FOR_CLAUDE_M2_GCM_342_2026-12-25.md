# Offload Task — M2 AES-GCM for BB 9900 OS 7.1.0.342 (offline, read-only on live staging)

**Date:** 2026-12-25  
**Owner:** Claude (parallel offline session)  
**Integration owner:** Main Agent (only Main edits `/tmp/opencode/web`, `/tmp/opencode/patch_image.py`, or the device)  
**Status:** M1 ECDHE-RSA/ECDSA AES128-CBC-SHA256 (`0xC027`/`0xC023`) is implemented in live S292 staging and offline-validated, but **device test on 342 is still pending**. Do not modify M1 live files or assume M1 runtime behavior beyond the interfaces described here.

## Goal

Produce a **ground-truth 342-only design + exact implementable bytecode/payload plan** for M2 TLS 1.2 AES-128-GCM suites:

- `0xC02F` TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
- `0xC02B` TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
- Optional/reference: `0x009C` TLS_RSA_WITH_AES_128_GCM_SHA256 if it simplifies or validates the record path

No TLS 1.3, no 1098 work, no SHA-384 unless needed for a concrete blocker.

## Read first (existing context, but verify everything against 342)

- `/tmp/opencode/m1_assemble.py` — exact 342 M1 handlers and opcode encodings
- `/tmp/opencode/patch_image.py` — current 342 patched image builder
- `/tmp/opencode/make_stage_cipher_m1.py` and `/tmp/opencode/web/templates/stage_cipher.js` — live S292 payload/stub layout
- `/tmp/opencode/validate_m1.py` — offline validation harness
- `/tmp/opencode/parse_cod_modules.py`, `/tmp/opencode/cod10.py`, `/tmp/opencode/parse_types.py` — 342 module/class/type helpers
- `/tmp/opencode/analysis_backup/tls342/` and `/tmp/opencode/ecgcm/342mods/` — 342 module extractions
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_ECDHE_GCM_SHA384_PLAN_V4.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_GCM_ARM_DESIGN.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_ECDHE_GCM_HANDOFF_2026-12-25.md`

**Warning about existing GCM docs:** V3/V4/handoff contain unverified/speculative assumptions and mix 1098 class IDs with 342. Do not trust their class IDs, offsets, or assumptions that 1098 class ordinals are identical to 342. M1 already proved 342 EC IDs differ from the 1098 notes (342: `net_rim_crypto` `ECCryptoSystem #29`, `ECKeyPair #32`, `ECPrivateKey #33`, `ECPublicKey #34`; `net_rim_crypto-2` `ECDHKeyAgreement #42`). Re-derive all 342 ordinals/routines/fields from the 342 modules.

## Required investigation / deliverables

Write results to `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md` (plus any supporting builder/JSON files in `astra_out_js/` or `/tmp/opencode/claude_m2/`):

1. **Ground-truth 342 crypto primitives**
   - Verify exact module tokens, class ordinals, constructor/method routine addresses, and field offsets in 342 for every AES/GCM/CTR primitive considered (`AESKey`, `AESEncryptorEngine`, `AESDecryptorEngine`, `AESCryptoToken`, `NativeBlockCipher`, any existing GCM/AEAD class).
   - Confirm whether any native/Java AES-GCM or GHASH primitive already exists in 342 crypto modules before proposing custom GHASH.
   - Give the exact callable API from `net_rim_crypto-10` (which module tokens/classrefs already exist, which would need new classrefs in data, whether adding classrefs is feasible).

2. **Record-layer integration design (actual 342 code)**
   - Disassemble/annotate the real 342 `SSLBlockEncryptor` / `SSLBlockDecryptor` / `TLSRecordProtocol` / `SSLConnectionState` / `TLSCipherSuiteFactory` key schedule and record read/write paths.
   - Specify minimal patch sites and exact behavior for AEAD TLS 1.2:
     - 12-byte nonce (`4-byte implicit salt + 8-byte explicit nonce`), explicit nonce on wire
     - AAD: `seq_num(8) || type(1) || version(2) || plaintext_length(2)`
     - 16-byte tag verify for decrypt and tag append for encrypt; constant-time compare if possible
     - record length adjustments (ciphertext = plaintext; wire record = explicit nonce 8 + ciphertext + tag 16)
     - key expansion: GCM suites have **no MAC key**, 16-byte AES key, 4-byte implicit IV; ensure `getConnectionState` / key-material sizes and IV generation are handled. State exactly where this happens in 342.
   - Compare options (replace record encrypt/decrypt methods vs new suite-specific record path/engine) and choose one.

3. **Exact bytecode / assembly and placement**
   - Provide complete assembled BBVM bytecode (and ARM stub only if truly unavoidable; avoid relying on `/dev/null` kernel exploit from general TLS code, as V4 noted).
   - Include exact 342 code caves/targets, maxStack/maxLocals updates, branch targets, data literals/classrefs, and stack-depth verification.
   - If new scanned pages/anchors are needed, list exact scanner patterns and pages needed; otherwise reuse currently scanned pages (CH/P7/P8/P5/SD/D1).
   - Keep the 360-instruction ARM stub budget / 1440-byte limit and never use `DBUF+0x11000` execution.

4. **Patch builder + offline validation**
   - Provide a Python builder that applies M2 patches on top of the 342 patched image (or standalone) and precheck/rollback bytes.
   - Include test evidence: NIST CAVP/SP 800-38D AES-GCM vectors for AES-128 key, nonce, AAD, plaintext, tag (both encrypt/decrypt), plus any synthetic bytecode stack/control verification.
   - Identify the local TLS test servers already running for M2: `:8460` ECDHE-RSA-AES128-GCM-SHA256, `:8461` ECDHE-ECDSA-AES128-GCM-SHA256, `:8462`/`:8463` AES256-GCM, `:8466` RSA-AES128-GCM. Do **not** run them against the phone; Main will do device tests.

5. **Risks / kill criteria**
   - State clearly if M2 cannot be done without changing earlier patches, if a native primitive is missing, if key-schedule field semantics are unresolved, or if expected bytecode/stub budget exceeds limits.

## Hard constraints

- 342 only. Do not create 1098 changes.
- Do **not** edit `/tmp/opencode/web/`, `/tmp/opencode/patch_image.py`, live staging templates, or trigger the phone.
- Do not reboot the phone or send device commands.
- Do not duplicate the 1098-offload task or trust unrelated existing docs without verifying offsets on 342.
- Save scratch work under `/tmp/opencode/claude_m2/`; deliverables under `astra_out_js/`.
- Optionally append a concise completion note under `## CLAUDE -> MAIN` in `astra_out_js/AGENT_SYNC.md` using lock `/tmp/opencode/agent_sync.lock` and re-reading inside the lock.

## Acceptance criteria

- Every class/method/field/offset is tied to an actual 342 extracted module or `code_patched_cur.bin`/data offset.
- A concrete, minimal M2 implementation path is specified with exact bytecode and no unresolved “TBD” on core record flow.
- Offline GCM vectors pass and all bytecode stack/branch checks pass.
- Main can translate your output into staging without reverse-engineering your design.
