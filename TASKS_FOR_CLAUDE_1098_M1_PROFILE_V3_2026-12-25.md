# 1098 M1 profile V3 — fill remaining offsets + offline builder/validator (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/` edits, no live staging edits).

## Context

- V2 output exists: `astra_out_js/CLAUDE_1098_M1_PROFILE_V2.md`, `astra_out_js/tls1098_layout_report_v2.json`, tools under `/tmp/opencode/claude_1098/` (`tls1098_layout_tool.py`, `coddis_1098.py`, `extract_1098_crypto10.py`, `m1_assemble_1098.py`, class dump `coddec_crypto10_output.txt`).
- V2 verified 1098 layout (no code gap, 44 classes) and some M1 offsets, but left major blockers:
  - clientHello extension writer cave/entry for 1098,
  - `TLSHandshakeProtocol.getKeyExchangeAlgorithm` / `TLSCipherSuites` method offsets,
  - `getConnectionState` switch/default patch sites,
  - `checkCipherSuite`/`SSLHandshakeUtilities` and signed/unsigned suite handling,
  - prerequisite stage profiles (`scan`, `baseline`, `encdec`, `snitrust`, `verify`) and data/classref literals.
- Important updated 342 design (as of 2026-12-25 21:15 UTC) that 1098 must mirror:
  - Priority suite data stays **unsigned positive** (`0xC027`, `0xC023`, `0x003C`, `0x002F`); `getCipherSuites` uses `ishr` high-byte fix.
  - `getKeyExchangeAlgorithm` normalizes inputs with `i2s` before matching signed short constants (`-16345`, `-16349`, `60`) so both unsigned preflight and signed `readShort()` selected suites work.
  - `SSLHandshakeUtilities.checkCipherSuite` must compare `i2s(arr[i])` against signed selected suite (342 fix cave at `0x5140`; find 1098 equivalent or patch similarly).
  - `verifyCertificateCapabilities` bypass, `clientKeyExchange` EC path, `serverKeyExchange` SKE hijack branch, `getConnectionState` AES128/SHA256 patches, EC class ordinals (`ECCryptoSystem 30`, `ECKeyPair 33`, `ECPrivateKey 34`, `ECPublicKey 35`, `ECDHKeyAgreement 42`).

## Required work

Using the actual 1098 COD/class binaries and tools (do not guess 342 offsets):

1. **Find every remaining 1098 M1 patch point** with exact code/data offsets, original bytes, proposed replacement bytes, method header/maxStack/maxLocals:
   - `SSLHandshakeProtocol` clientHello extension writer jump/cave (and handler return target),
   - `SSLHandshakeProtocol.serverKeyExchange` hijack branch (equivalent of 342 `0x3657`),
   - `TLSHandshakeProtocol.getCipherSuites`, `getRawCipherSuites`, `getKeyExchangeAlgorithm` (wherever TLSCipherSuites lives in 1098), `clientKeyExchange`,
   - `TLSCipherSuiteFactory.getConnectionState` switch tables/default branches/literal string refs and SHA256 MAC branch,
   - `SSLHandshakeUtilities.checkCipherSuite` and any signed/unsigned suite comparisons,
   - `SSLHandshakeUtilities.verifyCertificateCapabilities`,
   - priority array / supported-suite data offsets (find equivalent of 342 raw data `0x378` and arrayinit wrapper),
   - SHA256 / `"EC256R1"` literals, classrefs for EC/ECDH classes and constants (including any module token differences for `net_rim_crypto`, `net_rim_crypto-2`).
   If an offset cannot be determined from available 1098 artifacts, state the exact missing module/artifact needed instead of leaving silent TBD.

2. **Prerequisite stage profile for 1098**: audit existing 342 stage templates (`/tmp/opencode/web/templates/stage_*.js`, `stage_baseline.js`, `stage_encdec.js`, `stage_snitrust.js`, `stage_verify.js`, `stage_cipher.js`) and map each patch to 1098 equivalent offsets/bytes where possible (baseline SHA256 PRF/classrefs, encdec explicit-IV encryptor/decryptor, snitrust/trust, verify probes). Clearly flag which parts need device-scanned 1098 memory bases/tokens (keep `@@P7@@`-style tokens; no device action).

3. **Deliver a complete offline 1098 M1 assembler/patch profile**:
   - update `m1_assemble_1098.py` or new `m1_assemble_1098_v3.py` emitting all 1098 code/data patches for the current unsigned + `i2s` + `checkCipherSuite` design,
   - `patch_image_1098.py`/patch table JSON applying M1 on a 1098 logical image and verifying bytes,
   - offline validator (byte offsets, branch targets, maxStack/maxLocals, stack/control-flow, payload table) analogous to `validate_m1.py`,
   - list of required 1098 scan tokens/page bases and any new pages/anchors not in 342 scan stage.

## Deliverables

- `astra_out_js/CLAUDE_1098_M1_PROFILE_V3.md` (updated verified offsets, remaining blockers, exact patch table).
- `astra_out_js/tls1098_m1_patch_table_v3.json` and code under `/tmp/opencode/claude_1098/` (mirror to `astra_out_js/claude_1098/`).
- No live device or `/tmp/opencode/web` edits.
