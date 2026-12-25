# 1098 M1 profile V8 — resolve fixup I/O operands + EC256R1 literal and emit SKE/CKE/SNI (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/`, no staging edits).

## Context

V7 resolved the module-import/token map from actual 1098 COD binaries:
- module map: `net_rim_crypto` = mod 3, `net_rim_crypto-1` = 2, `net_rim_crypto-2` = 7, `net_rim_crypto-9` = 0x0a; crypto-10 already imports net_rim_crypto (mod 3), so no import-table growth for EC classes.
- routine token = callee method code offset; all 12 EC call tokens verified (ordinals 30/33/34/35/42); EC256R1 is absent from crypto-10 constant pool (must add literal via staging).
- Remaining blockers for `cave_ske` + `clientKeyExchange` EC path: DataBuffer I/O calls use load-time fixup-form `01ffff...` (non-relocatable as copied bytes); need real resolved method/selector operands or `_lib`/`invokevirtual_short` equivalents applicable from cave code. Also V6 `cave_ext` dropped SNI; must solve SNI via same mechanism or reuse original fixup-resolved call sites.

Canonical durable artifacts:
- 1098 binaries/layout: `opencode_work/claude_1098/net_rim_crypto-10_1098_code.bin`, `..._data.bin`, `tls1098_layout_full.json`; EC modules `crypto_orig_sibs/net_rim_crypto.cod`, `crypto_orig_sibs/net_rim_crypto-2.cod` (1098); decompiled signatures under `opencode_work/decbig/decompiled/net_rim_crypto/...`.
- V7 tools/reports under `opencode_work/claude_1098/`, `astra_out_js/claude_1098/`, `/tmp/opencode/claude_1098/`.

## Required work

1. **Build the 1098 fixup-table parser** over `net_rim_crypto-10` data section meta-header (see `tls1098_layout_full.json`: `routineFixups`, `staticRoutineFixups`, `virtualRoutineFixups`, `classCodeFixups`, etc.) and resolve the actual call sites needed by `cave_ext`/`cave_ske`/`clientKeyExchange` (DataBuffer read/write methods, byte/byte[]/String writers, EC constructors/methods):
   - Determine how `01ffff02` placeholders map to resolved method/selector operands and whether the resolved operand bytes can be relocated into a cave (e.g., operand is a pool/method index vs code-offset-keyed fixup); prove with byte-exact decode of existing resolved 1098 call sites and optional inline-patched image.
   - If direct copied operands are not relocatable, give the equivalent relocatable encodings (`invokevirtual_short` slot/argc or `_lib` calls) for each needed DataBuffer/writer routine, verified from 1098 class/method tables. No unresolved placeholders in emitted handlers.
2. **Add EC256R1 literal + any needed data entries** for 1098:
   - Find exact data-section offset(s)/free space and byte encoding for the `"EC256R1"` string literal + `ldc` reference expected by `ECCryptoSystem.<init>(String)`; give exact data patch bytes/offsets (and whether staging needs a new data token/slot).
   - Verify `ECCryptoSystem.<init>(String)` token 0x2b82 and all constructor/method tokens required by `cave_ske`/CKE (`ECKeyPair`, `ECPublicKey(ECCryptoSystem, byte[])`, `ECPrivateKey`/getters, `ECDHKeyAgreement.generateSharedSecret`, point encoding/getPublicKeyData) against actual 1098 binaries.
3. **Emit and validate remaining handler bytes**:
   - `cave_ske` (EC ServerKeyExchange parser, tail `0x289d`) — exact bytes, stack/CF/maxStack/maxLocals, no unresolved fixups.
   - `clientKeyExchange` EC/RSA replacement (`0x6fab` method/switch arm) — EC path builds 65-byte client point + ECDH shared secret into pre-master field, RSA path preserved; exact bytes and tokens.
   - `cave_ext` SNI fix (required for modern HTTPS): use resolved DataBuffer/writer operands or reuse original fixup-resolved call-site trampoline; emit exact SNI-capable extension writer (return `0x1fe4`) or document a hard technical blocker with byte proof. Keep validated extension parts.
   - Re-verify `cave_keyex_tls`/`cave_keyex_ssl`/`cave_ccs` and all cave layout/no-overlap; frame/maxStack/maxLocals updates.
4. **Complete full offline 1098 M1 pipeline**:
   - `m1_assemble_1098_v8.py`, `patch_image_1098.py` (all code + data patches, prechecks), `validate_m1_1098_v8.py` (every byte/branch/stack/CF, all handlers), patched logical image, complete `astra_out_js/tls1098_m1_patch_table_v8.json`.
   - Update `astra_out_js/CLAUDE_1098_M1_PROFILE_V8.md`; list remaining device-dependent scan bases/tokens and any new data/code tokens needed. Mirror tools to `/tmp/opencode/claude_1098/`, `astra_out_js/claude_1098/`, `opencode_work/claude_1098/`; append `AGENT_SYNC.md`.
   - Mark READY only when all handlers + data patches are emitted and validated; no live/device edits.
