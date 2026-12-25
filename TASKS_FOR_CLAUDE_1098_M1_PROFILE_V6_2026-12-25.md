# 1098 M1 profile V6 — resolve remaining handler tokens + emit complete profile (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/`, no staging edits).

## Context

V5 emitted/validated `cave_keyex_tls` (53B), `cave_keyex_ssl` (53B), and `cave_ccs` (25B), fixed cave allocation inside `verifyCertificateCapabilities` (465B cave; ext reserved 0x3f71..0x4025, SKE 0x4025..0x4075, etc.), and validated 27/27 checks. Remaining blockers were only missing verified tokens for:
- `cave_ext` (DataBuffer writer / `TLSNoCopyByteArrayOutputStream` slots & helper routines; getDomainName etc.),
- `cave_ske` (EC constructor `mod/cls/rout` tokens and field writer / point reader),
- `clientKeyExchange` EC/RSA replacement (`0x6fab` method; ECKeyPair/ECPrivateKey/getEC*/ECDH generateSharedSecret routine tokens/slots).

## Required work

1. Use the actual 1098 module binaries/layout in `opencode_work/claude_1098/` (durable) to verify every required call-site token from existing 1098 disassembly — do not infer from 342. Specifically:
   - find existing 1098 call sites / method tables for `DataBuffer`/`TLSNoCopyByteArrayOutputStream`/string/byte writers used by clientHello extension building; exact `invokestatic`/`invokevirtual`/`invokevirtual_short` encodings and routine ordinals;
   - verify 1098 EC class module/class tokens (`ECCryptoSystem #30`, `ECKeyPair #33`, `ECPrivateKey #34`, `ECPublicKey #35`, `ECDHKeyAgreement #42` in their modules) plus constructor/field/method routine tokens and maxStack/maxLocals;
   - verify `getKeyExchangeAlgorithm` map key semantics against 1098 `<clinit>` and M1 342 `i2s` model; ensure `cave_keyex_tls/ssl` uses correct internal map key for ECDHE internal id (`0x2f` equivalent) and returns the kex internal id used by 1098 `serverKeyExchange` switch and `clientKeyExchange` switch.
2. Emit concise, assembled bytes for:
   - `cave_ext` (extension writer returning `0x1fe4`),
   - `cave_ske` (EC SKE parser, tail `0x289d`),
   - `clientKeyExchange` replacement (`0x6fab` method / switch arm),
   - and any remaining `checkCipherSuite`/`getConnectionState`/data/literal patches.
   Provide exact target offsets, original bytes, new bytes, branch displacements, frame/maxStack/maxLocals updates, cave layout no-overlap proof.
3. Complete the offline 1098 M1 patch pipeline:
   - update `m1_assemble_1098_v6.py` / `patch_image_1098.py` / `validate_m1_1098_v6.py` or equivalent to patch a clean 1098 logical image with all code/data changes; byte-exact checks + stack/control-flow validation for every changed/added routine; produce an inline-patched 1098 image.
   - machine-readable `astra_out_js/tls1098_m1_patch_table_v6.json`;
   - explicit list of scan tokens/pages needed by staging (`@@P7@@` etc.), plus any prerequisite stage profile items still device-dependent.
4. Deliverables mirrored under `/tmp/opencode/claude_1098/`, `astra_out_js/claude_1098/`, `opencode_work/claude_1098/`; update `astra_out_js/CLAUDE_1098_M1_PROFILE_V6.md` and `AGENT_SYNC.md`. Mark READY only when every handler is emitted and validated.

No live edits or device actions.
