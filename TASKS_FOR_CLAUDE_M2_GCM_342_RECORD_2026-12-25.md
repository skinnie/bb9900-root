# M2 GCM 342 — record data path + final integration pass (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/` changes, no live staging edits).

## Where you are

Your AES/CTR/GHASH/GCM bytecode is validated on 342 (real 342 `net_rim_crypto-1` extracted from `chevka_payload.bin`; `AESEncryptorEngine` class #3 virtual 5 `encrypt` @ `0x06e6`, single-block ECB; `AESKey` ctor `0x0397`; engine ctors `0x073e`/`0x088f`). `TLSCipherSuiteFactory.getConnectionState` cipher/MAC blocks are decoded and GCM connection-state blocks assembled. Remaining blockers are the four items you listed. All must be resolved offline from existing 342 binaries.

Useful durable paths:
- 342 TLS code/data: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_work/analysis_backup/tls342/` and `/tmp/opencode/analysis_backup/tls342/` (includes `net_rim_crypto-10_342_code.bin`, `..._data.bin`, `net_rim_crypto-1_342_*`, `net_rim_crypto_342_*`, `net_rim_crypto-2_342_*`; mirrors in repo)
- Current M1 342 tooling: `/tmp/opencode/patch_image.py`, `/tmp/opencode/m1_assemble.py`, `/tmp/opencode/validate_m1.py`, `/tmp/opencode/web/templates/stage_cipher.js`; mirrors in `opencode_work/`
- Your M2 work: `/tmp/opencode/claude_m2/`, `astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md`, `astra_out_js/CLAUDE_M2_GCM_342_PATCH_TABLE.json`, `astra_out_js/claude_m2/`, `opencode_snapshot_2026-12-24/claude_m2/`

## Required work

1. **Pin suite→cipher-id mapping and key expansion (342 offsets/bytes).**
   - Determine exact mechanism by which selected suite ID maps to the cipher-id used by the two lookupswitches in `TLSCipherSuiteFactory.getConnectionState` (`0x6db9`, switches `0x6de1`/`0x6f9b`). Give exact descriptor/table offsets + format and patch bytes for `0xC02F`/`0xC02B` (and optional `0x009C` if low-risk).
   - Account for M1 unsigned priority array + `i2s`-normalized key-exchange selection + `checkCipherSuite` i2s cave. Extend raw `0x378` priority list with unsigned `0x0000C02F`, `0x0000C02B` (and optional `0x009C`) and define keyex match bytes (`i2s`-normalized signed constants `-16337`, `-16341`, or `156` positive) in `getKeyExchangeAlgorithm`.
   - Trace key-expansion (`SSLHandshakeUtilities`/`SSLPRF`/client/server write key/IV/MAC derivation) and confirm how 16-byte AES key + 4-byte implicit IV + 0 MAC key is obtained for GCM; specify exact 342 patch sites/bytes if any change is needed.

2. **Implement the record data path fully.**
   - Map and specify exact 342 fields for record sequence number (including `macHeader @0x5f1e` call path), read/write sequence handling/increment, record header lengths/version/type, and how sequence number is shared with CCS/Finished.
   - `updateWriteConnectionState` (`0x23cf`) / `updateReadConnectionState` (`0x22b9`) currently build CBC block engines; design a new AEAD/GCM branch that stores the raw `AESEncryptorEngine` + 4-byte implicit IV (and anything needed for H/tag) without breaking CBC suites.
   - Hook `SSLRecordProtocol.read`/`write` (or the exact clean record-layer methods) so GCM records use wire format `explicit_nonce(8) || ciphertext || tag(16)`, nonce `implicit_iv(4) || explicit_nonce(8)`, AAD `seq(8) || type(1) || version(2) || plaintext_len(2)` big-endian, CTR counter starting `J0+1`, and decrypt verifies tag before returning plaintext.
   - Give exact bytecode for any new GCM record driver/handlers (caves or full method replacements), stack/control-flow/maxStack/maxLocals proof, and exact patch sites/bytes. Reuse existing verified `gfmul/ghash/ctr` routines.
   - Ensure M1 CBC suites (`C027`, `C023`, `003C`, `002F`) remain untouched and functional; M2 must be **full-M2-or-nothing** (no half-enabled GCM suite that negotiates then fails).

3. **Build final M2 patch tooling + validation.**
   - `m2_assemble.py` with complete bytecode/patch table (targets, original bytes, replacement, branch math, cave locations, header maxStack/maxLocals, prechecks).
   - `m2_patch_image.py` applying all M2 code/data patches on top of the current 342 M1 patched image (or a clean original via M1 builder then M2); **only emit final when complete**.
   - Offline validation: byte-exact checks, BBVM stack/control-flow checks for all new routines, NIST SP 800-38D TC2/TC3/TC4 + tamper rejection, test that M1 CBC handshake path bytes/offsets are unaffected where expected.
   - Explicitly state cave/code-budget usage and whether any new scanned pages/anchors are needed for staging (main will integrate later; no live edits/device).

4. **Deliverables**
   - Update `astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md` (status only `READY FOR INTEGRATION` when record path + suite mapping + key expansion + patch builder are byte-exact validated).
   - Update `astra_out_js/CLAUDE_M2_GCM_342_PATCH_TABLE.json`.
   - Mirror final Python tools to `astra_out_js/claude_m2/` and `opencode_snapshot_2026-12-24/claude_m2/` (and durable repo `opencode_work/claude_m2/` if convenient).
   - If any single fact truly cannot be resolved offline, name the exact field/offset and the one device read/log needed; do not leave hidden TBDs.

No live edits, no device action.
