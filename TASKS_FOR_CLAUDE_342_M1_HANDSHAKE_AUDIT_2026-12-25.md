# 342 M1 ECDHE handshake audit + fix validation (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/` edits, no live staging edits).

## Current state (2026-12-25 21:15 UTC)

The 342 M1 patch is now past the original “no ClientHello” blocker. Confirmed on device:

- ClientHello is sent with suites `C027 C023 003C 002F 0038 0035 0005 0004 0016 0013 000A 0015 0012 0009 00FF`, SNI, sigalgs `0401/0403`, groups `0017`, point format `0`.
- `:8464` (ECDHE-RSA-AES128-SHA256) returns `ServerHello` selecting `C027`, `Certificate`, and `ServerKeyExchange` (`curve_type=03`, `named_curve=0017`, 65-byte uncompressed point, trailing sigalg/signature).
- The client then immediately sends fatal alert `02 47` (`insufficient_security`) + close_notify **before** processing ServerKeyExchange. Root cause identified: `SSLHandshakeProtocol.serverHello` stores `readShort()` as signed `-16345`, then calls `SSLHandshakeUtilities.checkCipherSuite(int[] offered, int selected)` at 342 `0x548f`; offered list has unsigned `0x0000C027`, selected is signed `0xFFFFC027`, so exact `if_icmpne` fails and serverHello sends alert 71.
- Proposed fix being tested in `fix_t4.html`: patch `checkCipherSuite` entry `0x548f` to `0e a2 af fc` (`enter; goto_w 0x5140`) and place normalized loop at cave `0x5140` inside dead `verifyCertificateCapabilities` body: `3f a7 4f 23 50 3a 39 99 0f 3f 3a af 72 38 94 03 2c 18 78 03 01 a1 ef 23 18` (inserts `i2s` after `iaload`).
- Current priority data at raw `0x378` is **unsigned** `[0x0000C027, 0x0000C023, 0x003C, 0x002F]`; `getCipherSuites` uses `ishr` at `0x880b`; `getKeyExchangeAlgorithm` at `0x70d5` is patched with `i2s` normalization: `dd6d1b700037722627c0ffff9405242fa11d37722623c0ffff9405242fa1103772263c0000009405242fa1033772010c0002c2010a1b` (54 bytes).
- Current code patches are reflected in `/tmp/opencode/web/fix_t4.html` (latest static page), `/tmp/opencode/web/templates/stage_cipher.js` (still older signed/page template — do NOT edit), `/tmp/opencode/patch_image.py`, `/tmp/opencode/m1_assemble.py`, `/tmp/opencode/validate_m1.py`; offline 342 images under `/tmp/opencode/analysis_backup/tls342/` and `/tmp/opencode/analysis_backup/net_rim_crypto-10_342_data_raw.bin`. Some paths mirror into `opencode_work/` in the repo.

## Required audit (no device actions)

1. **Verify the `checkCipherSuite` patch** at 342 code `0x548f` / cave `0x5140`:
   - exact bytes, branch displacement (`goto_w` operand math), stack/locals against `checkCipherSuite` method header, interaction with trailing method metadata at `0x54a8..0x54bd`, and whether cave invocation under `checkCipherSuite` frame is sound.
   - confirm `verifyCertificateCapabilities` is harmless after `0e 1f` so its dead body is a safe cave.

2. **Audit all signed/unsigned suite-ID uses in the 342 TLS client path after ClientHello**: every use of `SSLHandshakeProtocol.field19`, `getRawCipherSuites`/`getPriority` arrays, `getKeyExchangeAlgorithm`, `checkCipherSuite`, `SSLCipherSuites.export`, `TLSCipherSuites.notSupported/export`, `TLSRecordProtocol`/`TLSCipherSuiteFactory.getConnectionState`, `SSLHandshakeUtilities.checkForDH` etc. Report any remaining place where unsigned offered values or signed `readShort()` values can mismatch (especially for `C027`, `C023`, `003C`, `002F`) and exact minimal patch if needed.

3. **Audit the post-ServerHello M1 path for the next likely failure(s)**:
   - `SSLHandshakeProtocol.serverKeyExchange` 342 `0x3621`/hijack branch `0x3657` (`ske_ec_handler` in `m1_assemble.py`): verify kex `Byte(1)` dispatch reaches `0x3657`, curve/point parsing, whether leaving sigalg+signature unread is safe (transcript hash update happens where?), and whether `ECCryptoSystem("EC256R1")`/`ECPublicKey` classrefs and exception paths are correct.
   - `TLSHandshakeProtocol.clientKeyExchange` 342 `0x816c`: verify the EC path writes TLS 1.2 ECDHE ClientKeyExchange (1-byte point length + 65-byte point), computes shared secret via `ECDHKeyAgreement.generateSharedSecret`, and stores the pre-master secret where `generateMasterSecret` expects (raw ECDHE shared secret vs 48-byte RSA PMS; check exact lengths/fields in 342 classes).
   - `generateMasterSecret` / `generateKeyMaterial` / TLS 1.2 SHA-256 PRF path: confirm existing baseline patches suffice for ECDHE and that expected master-secret input is the ECDH secret bytes, not a `0303`-prefixed RSA PMS.
   - `TLSCipherSuiteFactory.getConnectionState` / `SSLConnectionState` / `SSLRecordProtocol` MAC + key expansion for `C027/C023/003C`: verify AES-128-CBC + HMAC-SHA256 (MAC key 32 bytes, block 16, explicit IV) path patches at `0x6e74/0x702f/0x705b` and encrypted Finished framing are consistent.
   - certificate chain/capability handling: confirm `verifyCertificateCapabilities` bypass and trust path won't reject ECDSA or RSA server certs before SKE.

4. **Fix the keyex overwrite hazard**: current 54-byte `getKeyExchangeAlgorithm` body at `0x70d5..0x710a` overwrites `TLSCipherSuites.getSupportedCipherSuites` at `0x70ec`. We observed current tests work without that method, but propose a safe cave relocation (or compact patch) and exact bytes so we stop corrupting it, including any `goto_w` encoding/branch-range checks. If `getSupportedCipherSuites` is actually called anywhere in client handshake, flag it.

## Deliverables

- `astra_out_js/CLAUDE_342_M1_HANDSHAKE_AUDIT.md` with concrete offsets, bytes, call-site table, verified/blocked status and recommended next patch list (prioritized by likelihood of being the next handshake blocker).
- Machine-readable patch/fix notes (JSON or Python) under `/tmp/opencode/claude_m1_audit/` and preferably mirrored to `astra_out_js/claude_m1_audit/`.
- No live edits, no device testing.
