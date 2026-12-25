# 1098 M1 profile V4 — trace remaining points + solve cave relocation (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/`, no staging edits).

## Context

- V3 deliverables exist: `astra_out_js/CLAUDE_1098_M1_PROFILE_V3.md`, `astra_out_js/tls1098_m1_patch_table_v3.json`, tools under `/tmp/opencode/claude_1098/` (mirrored in `astra_out_js/claude_1098/` and `opencode_work/claude_1098/`).
- Durable 1098 binaries/layout are also in `opencode_work/claude_1098/` (`net_rim_crypto-10_1098_code.bin`, `net_rim_crypto-10_1098_data.bin`, `tls1098_layout_full.json`) so /tmp clearing will not lose them; update tool defaults to read durable copies if needed.
- V3 correctly found: 1098 `net_rim_crypto-10` has no code gap (only 1 trailing zero byte), so 342's cave-based injection is blocked until a relocation strategy is found; `getCipherSuites` high-byte fix is `ishr` at `0x764a` (not NOP).
- V3 also found: `checkCipherSuite` compare at `0x42da/db/dc`; TLS/SSL `getKeyExchangeAlgorithm` at `0x5f14`/`0x13e0`; `getConnectionState` SSL switch `0x0f52`, TLS `0x5bf8..0x5ecf`; `verifyCertificateCapabilities` `0x3f6f`; `clientHello` `0x1d9d..0x2048`; `serverKeyExchange` `0x2460..0x28fb`.

## Answer / next work (yes, continue)

1. **Solve the no-cave problem without a code gap.**
   - On 1098, patching a method to return immediately makes its remaining original body dead code (just as 342 uses the dead `verifyCertificateCapabilities` body at `0x5140` as the `checkCipherSuite` cave).
   - Inspect 1098 `SSLHandshakeUtilities.verifyCertificateCapabilities` (starts `0x3f6f`) and other dead/error-only bodies to locate safe internal caves large enough for:
     - M1 extension writer (~172B on 342; check record-layer/challenge constraints),
     - SKE EC handler (~64B),
     - any keyex remap/normalization cave,
     - optional checkCipherSuite cave.
   - Also check other classes/methods in 1098 crypto-10 that are unused on the client TLS path (e.g. server-only or obsolete SSL/WTLS tables) and measure contiguous usable dead bytes. Provide exact entry/target bytes + `goto_w` displacement math, and method header maxStack/maxLocals constraints for branch-into-cave execution (342 pattern: keep original `enter` at method entry, branch to cave, `ireturn`/`areturn` there; preserve trailing method metadata).
   - If no in-module cave is large enough for a routine, propose alternatives with exact evidence (e.g., use a scanned code page from another module as an extra patch target, split routine into small in-place/dead-body pieces, or use an unused method slot).

2. **Trace the remaining M1 semantic jump points on 1098:**
   - `clientHello` extension write-back location (where 342 jumps at `0x315b` into the `0x36a0` ext writer and returns to `0x31a5`), with exact 1098 jump site + return site + bytes.
   - `serverKeyExchange` hijack branch equivalent to 342 `0x3657` (which kex value branch, exact target and tail return `0x3a5e` equivalent on 1098).
   - Complete exact 1098 patch bytes for all M1 targets under the updated 342 design:
     - unsigned priority array + data offset,
     - `getCipherSuites` `ishr` at `0x764a`,
     - `getKeyExchangeAlgorithm` TLS (`0x5f14`) and SSL (`0x13e0`) `i2s` normalization remap to key `0x2F` / signed short compare,
     - `checkCipherSuite` `i2s` normalization (exact bytes + cave if needed),
     - `verifyCertificateCapabilities` bypass,
     - `TLSCipherSuiteFactory.getConnectionState` defaults/SHA256 branch and literal refs,
     - `TLSCipherSuite` priority data/literals (`SHA256`, `EC256R1`) + classrefs for EC/ECDH with verified ordinals,
     - clientHello/SKE/CKE replacement bytes with 1098 class/module tokens and maxStack/maxLocals changes.
   - Re-verify 1098 module/class ordinals used by patch bytecode (`EC*`, `AES*`, `ECDHKeyAgreement`, etc.) — state which are verified from 1098 COD binaries vs inferred.

3. **Build the complete offline 1098 M1 profile:**
   - `m1_assemble_1098_v4.py` / `patch_image_1098.py` emitting all 1098 code/data patches + prechecks,
   - 1098 offline validator (byte/stack/control, branch target math, maxStack/maxLocals, payload/segment table),
   - machine-readable patch table `astra_out_js/tls1098_m1_patch_table_v4.json`,
   - list of required 1098 scan tokens/pages and any new pages/anchors needed by staging (no device actions).
   - Keep prerequisite-stage mapping (scan/baseline/encdec/snitrust/verify) explicit: what is known offline with `@@` tokens vs what still requires a 1098 device scan.

## Deliverables

- `astra_out_js/CLAUDE_1098_M1_PROFILE_V4.md`
- `astra_out_js/tls1098_m1_patch_table_v4.json`
- code under `/tmp/opencode/claude_1098/` and mirrored durable copies under `astra_out_js/claude_1098/` and `opencode_work/claude_1098/`.
- No live edits / no device.
