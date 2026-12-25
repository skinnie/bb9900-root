# M2 AES-GCM 342 — implementation pass (GHASH, CTR, record patches, NIST validation)

Your bytecode/API work is accepted. This next pass must turn the design into concrete, assembled, offline-validated M2 code. Do **not** edit `/tmp/opencode/web/`, `/tmp/opencode/patch_image.py`, or touch the phone.

## Ground truth to carry forward

- 342 module tokens in `net_rim_crypto-10`:
  - `0x03` = `net_rim_crypto-1` (`AESEncryptorEngine #3`, routine `0x06e6` encrypt)
  - `0x04` = `net_rim_crypto` (`AESKey #1`, ctor routine `0x0397` for `byte[]`)
  - `0x05` = `net_rim_crypto-9`
  - `0x0e` = `net_rim_crypto-2`
- Direct nonvirtual AES block encrypt call (argc 5, no methodref needed):
  `04 03 e6 06 05` (`invokenonvirtual_lib`, mod=3, routine=0x06e6, parm=5).
  Confirm exact stack order: receiver, input byte[], inputOffset, output byte[], outputOffset; returns void.
- Constructor options: `AESEncryptorEngine.<init>(AESKey)` at `0x088f` (parm 2) or `(AESKey,int=16)` at `0x073e` (parm 3). Keep `new_lib` + `dup` + args + `invokespecial_lib` stack-balanced.
- **High-bit suite signedness (updated 2026-12-25 21:15 UTC — overrides earlier signed-priority note):** 342 `serverHello` reads the selected cipher suite with signed `DataBuffer.readShort()`, so `0xC027`/`0xC023` arrive as `0xFFFFC027`/`0xFFFFC023` in `field19`, while ClientHello/preflight and priority lists use unsigned positive suite IDs. The working M1 model is:
  - Priority data at raw `0x378` stays **unsigned positive** (`0x0000C027`, `0x0000C023`, `0x003C`, `0x002F`); `getCipherSuites` uses arithmetic `ishr` at 342 `0x880b` (`ishl 8` -> `ishr 8`) to emit `C0 27`/`C0 23`.
  - `getKeyExchangeAlgorithm` (342 `0x70d5`) normalizes each input with `i2s` before matching signed short constants (`-16345`, `-16349`, `60`), so both unsigned `0xC027` and signed `0xFFFFC027` inputs hit the same `Byte(1)` remap. Byte-exact 54B patch: `dd6d1b700037722627c0ffff9405242fa11d37722623c0ffff9405242fa1103772263c0000009405242fa1033772010c0002c2010a1b` (branch targets change from old 50B version due to inserted `0x72 i2s`).
  - `SSLHandshakeUtilities.checkCipherSuite(int[],int)` (342 code `0x548f`) compares the raw offered `int[]` against the signed selected suite, so M1 is adding a normalization patch (entry `0e a2 af fc` -> cave `0x5140` inside dead `verifyCertificateCapabilities` body: `3fa74f23503a39990f3f3aaf723894032c18780301a1ef2318`, i.e. `arr[i] i2s` compare).
  - M2 suites: `0xC02F` = signed `0xFFFFC02F` (-16337), `0xC02B` = signed `0xFFFFC02B` (-16341), optional `0x009C` stays positive 156. Keep priority data unsigned (`0x0000C02F`, `0x0000C02B`) and apply `i2s` normalization in M2 keyex/check comparisons.
  - Do not assume `getConnectionState` defaults: current M1 defaults route unknown suites to AES128-CBC + SHA256, so M2 GCM suites must be explicitly recognized and routed to the AEAD/GCM path.
  - Also note M1's 54B `getKeyExchangeAlgorithm` body currently overwrites `TLSCipherSuites.getSupportedCipherSuites` at `0x70ec..0x710a`; this is a known temporary hazard. M2 integration must not enlarge that overlap further, and if possible relocate the routine to a safe cave / restore `getSupportedCipherSuites`.

## Required work

### 1. Complete GCM bytecode (no pseudocode/TBD)

Implement and assemble all routines in `/tmp/opencode/claude_m2/`:

- GF(2^128) GHASH multiplication (4×32-bit representation; verify signed/unsigned shifts available in 342 BBVM; no unsupported opcodes).
- GHASH update over AAD and ciphertext with zero padding and standard 128-bit length block (`len(AAD)||len(C)` in bits, big-endian).
- AES-CTR wrapper using `AESEncryptorEngine.encrypt` (`04 03 e6 06 05`), 12-byte nonce → J0 = nonce || 0x00000001 for 96-bit nonce, encryption/decryption counters start at J0+1 (increment last 32 bits big-endian), XOR 16-byte blocks, final partial block handling.
- AES-128-GCM encrypt record handler and decrypt record handler for TLS 1.2:
  - wire payload: 8-byte explicit nonce || ciphertext || 16-byte tag
  - nonce = 4-byte implicit IV (from key block) || 8-byte explicit nonce; choose/verify explicit nonce generation (e.g., record sequence number or write counter) and where it is stored
  - AAD = sequence_number(8, big-endian) || type(1) || version(2) || plaintext_length(2, big-endian)
  - tag = AES_K(J0) XOR GHASH(H, AAD, ciphertext); decrypt must verify tag before returning plaintext (constant-time compare if possible)
  - record header length changes to `8 + ciphertext_len + 16`; no HMAC/MAC key
- For each routine give: exact assembled hex bytes, maxStack/maxLocals, branch targets, local layout, and a stack/control-flow checker result. Keep total stub/cave budget within limits and note if any new scanned pages/anchors are needed.

### 2. Exact 342 record-layer and key-schedule patch sites

Use actual 342 `net_rim_crypto-10` code/data and provide exact offsets (no 1098 guesses):

- `TLSCipherSuiteFactory.getConnectionState` (and `SSLConnectionState` fields/setters): how to mark a suite as AEAD/GCM; what values set cipher/key/IV/MAC/no-MAC fields so key expansion produces:
  - 16-byte AES key
  - 4-byte implicit IV
  - no MAC key / MAC length 0 (or whatever exact existing state model requires)
- key expansion / write-key / client_write_key / server_write_key / IV generation path in 342: exact methods/offsets and size calculations for GCM vs CBC.
- record encrypt path (`SSLBlockEncryptor` / `SSLRecordProtocol`/`TLSRecordProtocol` write) and decrypt path (`SSLBlockDecryptor` read): exact method offsets/fields to hook in the GCM framing/tag/AAD/sequence-number logic. Show how sequence number is read, incremented, and shared with Finished/CCS.
- `getPriority` / `getCipherSuites` / `getKeyExchangeAlgorithm` / `checkCipherSuite` updates needed for `C02F/C02B` (and optionally `009C`), including signedness.
- New class/field/data requirements: identify whether new fields or classrefs/data entries are needed; give exact data offsets/free space and verify with 342 module layout. If a new field slot is needed, prove it is safe or propose reusing existing unused fields.

### 3. Patch builder + offline validation

- Deliver `/tmp/opencode/claude_m2/m2_assemble.py` (or equivalent) that emits all bytecode payloads and a patch table with: target section/page token, logical/data offset, original bytes, replacement bytes, prechecks, maxStack/maxLocals changes, branch calculations, and cave addresses.
- Deliver `/tmp/opencode/claude_m2/m2_patch_image.py` applying M2 on top of the current 342 M1 patched image (`/tmp/opencode/code_patched_cur.bin` / `data_patched_cur.bin` or original + `patch_image.py`) and verify every byte.
- NIST SP 800-38D AES-128-GCM validation in Python for:
  - empty and non-empty AAD
  - multi-block plaintext / ciphertext
  - encrypt and decrypt, tag mismatch rejection
  - test vectors with known keys/nonces/ciphertext/tags (include all expected values and pass/fail output)
- Bytecode stack/control validation for every new routine; verify max stack/locals against routine headers and cave extents.
- If possible, simulate the bytecode logic against the NIST vector (or at least verify algorithm code mirrors the tested Python reference line-for-line with offsets/operands).

### 4. Deliverables

Update:
- `astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md` with complete bytecode table + exact patch sites, status only "READY FOR INTEGRATION" when all above is concrete.
- `astra_out_js/CLAUDE_M2_GCM_342_PATCH_TABLE.json` (or similar) machine-readable patch/bytecode/precheck table.
- Scratch code/tests under `/tmp/opencode/claude_m2/`.

Do not deploy or test on the phone; Main owns device testing after M1 is confirmed. If any part is blocked, state the exact missing 342 offset/field and what evidence is needed rather than leaving TBD in the core flow.
