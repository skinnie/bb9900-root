# M2 GCM 342 — final unblock + implementation pass (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/`, no live staging edits).

## Your previous report: AES blocker resolved

The AES ordinals were not in `net_rim_crypto-10`; they live in the **342** `net_rim_crypto-1` module inside `chevka_extract/chevka_payload.bin`. Main extracted the real 342 module now:

- Binary dumps (durable copies in repo too):
  - `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/analysis_backup/tls342/net_rim_crypto-1_342_code.bin`
  - `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/analysis_backup/tls342/net_rim_crypto-1_342_data.bin`
  - `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/analysis_backup/tls342/net_rim_crypto-1_342_aes_classes.json`
  - live copies under `/tmp/opencode/analysis_backup/tls342/net_rim_crypto-1_342_*`

Verified 342 facts (from `parse_cod_modules.Module('crypto1')` against payload):
- `0x03` = `net_rim_crypto-1`; `0x04` = `net_rim_crypto`.
- `net_rim_crypto-1` class **#3** = `net.rim.device.api.crypto.AESEncryptorEngine`:
  - virtual 5 = `encrypt` at routine **`0x06e6`**. Body is exactly:
    `0e 6700 6701 40 39 42 3b 01080006 1f` = `enter; aload_0_getfield field0(_cryptoToken); aload_0_getfield field1(_context); aload_1; iload_2; aload_3; iload_4; invokevirtual op1=0x0008 argc=6; return`
  - => it forwards to the AES crypto-token context for one 16-byte block (raw block cipher; CBC is separate `AESCBCEncryptorEngine` class #1). **ECB single-block mode confirmed.**
  - ctor `0x073e` = `(AESKey, int keyLength)` parm3; ctor `0x088f` = `(AESKey)` -> calls `0x073e` with 16, parm2; other ctors `0x079f`, `0x0816`, `0x0832`.
  - fields: `_cryptoToken`, `_context`, `_key`, `_useCPAProtection`, `_useFIPSMode`, `_blockLength`, `_keyLength`.
- `net_rim_crypto` class **#1** = `net.rim.device.api.crypto.AESKey`:
  - ctor `0x0397` = `(byte[] keyData)` parm2 (body calls `05 f6 03 03` on the byte[] and offset 0).
- Therefore the earlier GCM bytecode call is valid for 342:
  - `new AESKey`: `b9 04 01 cf 40 06 04 97 03 02 57`
  - `new AESEncryptorEngine(key)`: `b9 03 03 cf 41 06 03 8f 08 02 58`
  - block encrypt: `04 03 e6 06 05` (`invokenonvirtual_lib mod=03 rout=0x06e6 parm=5`) — receiver `AESEncryptorEngine`, args `(byte[] in, int inOff, byte[] out, int outOff)`, returns void.
- Keep your already-validated `gfmul`/`ghash`/`ctr` bytecode and BBVM interpreter tests. Do **not** redo them unless you find an opcode/table error.

## Current M1 342 integration facts (for compatibility)

- M1 is now verified working on device (both ECDHE-RSA and ECDHE-ECDSA SSL/TLS1.2 handshakes + public sites).
- Current M1 design:
  - priority data at raw `0x378` is **unsigned**: `[0x0000C027, 0x0000C023, 0x003C, 0x002F]`.
  - `getCipherSuites` high-byte fix = `ishr` at `0x880b`.
  - `getKeyExchangeAlgorithm` at `0x70d5` uses `i2s` normalization (54B body; signed short constants) so unsigned preflight/suite values and signed `readShort()` selected values both match.
  - `SSLHandshakeUtilities.checkCipherSuite` at `0x548f` is patched with `enter; goto_w 0x5140` + `i2s` compare cave (25B at `0x5140`), because `field19` is signed while offered list is unsigned.
  - `verifyCertificateCapabilities` at `0x5130` = `0e 1f`; its dead body hosts the cave above.
- For M2: keep suite IDs unsigned in the priority array (`0x0000C02F`, `0x0000C02B`, optional `0x009C`), extend `getKeyExchangeAlgorithm` with `i2s`-normalized matches (`-16337`, `-16341`, `156`), and ensure `checkCipherSuite` i2s cave continues to match all suites. Do not revert to signed priority data; that path was tested and broke pre-ClientHello keyex lookup.

## Required work to finish M2

1. Use the verified 342 AES facts above; if you want byte-exact proof, run your BBVM/bytecode locally using the extracted 342 crypto-1 dumps.
2. Finish the remaining exact 342 M2 design + assembled patches:
   - **Record hooks:** exact 342 methods/offsets for TLS record encrypt/decrypt and sequence-number field; where to hook AES-GCM framing `explicit_nonce(8) || ciphertext || tag(16)`, AAD `seq(8)||type(1)||ver(2)||len(2)`, nonce `implicit_iv(4)||explicit_nonce(8)`, tag verify before plaintext release.
   - **Key schedule / connection state:** exact 342 fields/setters and key-expansion sizing for AES-128-GCM: 16-byte key + 4-byte implicit IV, no MAC key; mark GCM suites AEAD so no HMAC/SHA256 MAC is expected. Give concrete `getConnectionState` switch/default byte patches and any `SSLCryptoSystemProperties`/`SSLConnectionState` updates.
   - **Suite tables:** exact extension of M1 priority data at `0x378` to include `C02F/C02B` (and optional `009C`), preserving M1's unsigned + `i2s` model.
   - If a new field/classref/data literal is needed, give exact 342 code/data offset, original bytes, free-space proof, and any maxStack/maxLocals changes.
3. Keep your validated routines; produce final concrete assembler/patch builder and offline validation:
   - `m2_assemble.py` (all final bytecode + patch table with targets/prechecks/maxStack/maxLocals/branches/caves)
   - `m2_patch_image.py` applying M2 on top of current 342 M1 image (current M1 sources: `/tmp/opencode/patch_image.py`, `/tmp/opencode/m1_assemble.py`, `/tmp/opencode/validate_m1.py`; mirrors in `opencode_work/`)
   - NIST SP 800-38D tests (TC2/TC3/TC4 already pass; rerun end-to-end)
   - stack/control-flow validation for every new routine; include byte-exact output files.
4. Update durable deliverables:
   - `astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md` (status only `READY FOR INTEGRATION` when every item is concrete)
   - `astra_out_js/CLAUDE_M2_GCM_342_PATCH_TABLE.json`
   - mirror Python tools to `opencode_snapshot_2026-12-24/claude_m2/` and/or repo `astra_out_js/claude_m2/`.
5. If something is still unknowable offline, state the exact missing offset/field and what single device read/log would resolve it; do not leave hidden TBDs.

No live edits or device actions.
