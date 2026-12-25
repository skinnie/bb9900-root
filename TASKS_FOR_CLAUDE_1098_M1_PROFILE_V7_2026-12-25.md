# 1098 M1 profile V7 — EC import-table parser + emit remaining SKE/CKE handlers (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/`, no staging edits).

## Context / answer to V6 question

Yes: build the EC import-table parser and emit the remaining handler bytes. Confirmed 1098 modules are already available offline and identical in multiple places:

- `crypto_orig_sibs/net_rim_crypto.cod` — 7.1.0.1098, 75,808 B, sha256 `74983c03e866663aa7f6c8a84656d13b8ce8d2ae988fb6e0aa639818816c778c`
- `crypto_orig_sibs/net_rim_crypto-2.cod` — 7.1.0.1098, 68,104 B, sha256 `d0aea19ba0cb6e80979f0152114c0b13674fd0419d6aeb53243cad20d7f513d7`
- Byte-identical copies exist at `opencode_work/ecgcm/net_rim_crypto.cod` and `opencode_work/ecgcm/net_rim_crypto-2.cod`.
- `crypto_orig_sibs/net_rim_crypto-1.cod` is also 1098 (88,428 B). Avoid `crypto_signed_patched/` for canonical extraction.
- 1098 decompiled sources for signatures/classes (addresses are 0, use only for names/signatures): `opencode_work/decbig/decompiled/net_rim_crypto/net/rim/device/api/crypto/` (`ECCryptoSystem.java`, `ECKeyPair.java`, `ECPrivateKey.java`, `ECPublicKey.java`, `ECDHKeyAgreement.java`; module headers confirm net_rim_crypto / net_rim_crypto-2 and class IDs 30/33/34/35/42).
- Existing 1098 extraction tools under `opencode_work/claude_1098/` (`tls1098_layout_tool.py`, `parse_1098_cod.py`, `parse_1098_classes.py`, `coddis_1098.py`); extend these or write a focused `import_lib_1098.py`.

## Required work

1. **Build the 1098 module/import parser**:
   - Parse `net_rim_crypto-10` import/fixup tables to identify its module-index tokens for `net_rim_crypto` (0x04?), `net_rim_crypto-1` (0x03?), `net_rim_crypto-2` (0x0e?), `net_rim_crypto-9` etc (do not assume; verify from actual 1098 headers).
   - Parse `net_rim_crypto.cod` and `net_rim_crypto-2.cod` class tables + method tables/routine offsets for the EC classes and ECDH, verifying class ordinals 30/33/34/35 and 42 against the actual COD binaries.
   - Report exact routine offsets/tokens for every call needed by `cave_ske` and `clientKeyExchange`:
     - `ECCryptoSystem.<init>(String)` and/or other constructors;
     - `ECKeyPair.<init>(ECPrivateKey, ECPublicKey)`/constructors and getters `getPrivateKey`/`getPublicKey` (or exact 1098 equivalents);
     - `ECPrivateKey`/`ECPublicKey` constructors (including `ECPublicKey(ECCryptoSystem, byte[])` and any key-from-private constructor);
     - `ECDHKeyAgreement.generateSharedSecret(ECPrivateKey,ECPublicKey,boolean)` (module/class/routine offsets; exact signature per decompiled source);
     - `getPublicKeyData(boolean)` / point encoding helpers used by CKE;
     - verify 1098 import table has module indices for needed modules, or state the exact extra import/fixup-entry patch mechanism needed (if an import entry is absent) with proof and byte encoding.
   - Include mechanism evidence: how `new_lib`/`invoke*_lib` module/class/routine tokens map to import/fixup tables in 1098, and byte-exact test decode of at least one existing 1098 cross-module call.

2. **Emit + validate remaining handlers** (using V6 cave layout, 1098 cave `verifyCertificateCapabilities` region):
   - `cave_ske` (EC ServerKeyExchange parser; tail `0x289d`) with exact 1098 tokens, stack/CF/maxStack/maxLocals.
   - `clientKeyExchange` replacement (`0x6fab` method / CKE switch arm `0x701c`/`0x6fc3` as appropriate): EC path generating 65-byte client point + ECDH shared secret into pre-master field, RSA path preserved; exact bytes.
   - **SNI requirement:** V6's `cave_ext` dropped SNI because variable `byte[]`/`String` writes use load-time fixup-form `01ffff02` sites. Do not leave SNI dropped if it can be solved: investigate reusing the original fixup-resolved call sites (e.g., trampoline/helper placed where fixups exist), or calling a routine-token/_lib-addressable writer in `net_rim_crypto-9`/`net_rim_crypto-10`, or retaining the original host-extension writer path and appending static extensions. Modern HTTPS hosts (Google/GitHub/Cloudflare) require SNI; document the exact mechanism or the hard technical reason it cannot be relocated.
   - Verify/repair any tokens in `cave_ext`/`cave_keyex_tls`/`cave_keyex_ssl`/`cave_ccs` where cross-module references are needed; keep validated 33/33 checks.
   - Confirm `getConnectionState` and `serverHello`/`serverKeyExchange`/`clientKeyExchange` kex internal ID consistency.
3. **Complete offline profile build**:
   - Update `m1_assemble_1098_v7.py`, `patch_image_1098.py` (or equivalent), `validate_m1_1098_v7.py` — full 1098 code/data patch set, byte-exact prechecks, branch math, stack/control-flow, patched logical image.
   - Write `astra_out_js/tls1098_m1_patch_table_v7.json` and `astra_out_js/CLAUDE_1098_M1_PROFILE_V7.md`.
   - List staging tokens/pages needed; mark READY only if every handler and patch is emitted+validated. Mirror tools to `/tmp/opencode/claude_1098/`, `astra_out_js/claude_1098/`, `opencode_work/claude_1098/`; append `AGENT_SYNC.md`.

No live/device edits.
