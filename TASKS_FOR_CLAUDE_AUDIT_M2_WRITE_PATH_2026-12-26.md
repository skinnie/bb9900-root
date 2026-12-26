# Task: Audit M2 V7 write-handler path and pre-ClientHello reachability (342)

Date: 2026-12-26. Owner: Claude audit session (forked background worker).

## Ground truth
- M1 baseline `/tmp/opencode/code_patched_cur.bin` works on BB9900 342 device; M2 V7 candidate `/tmp/opencode/code_candidate_v7.bin` = baseline + 28 patches in `astra_out_js/claude_m2/m2_candidate_v7_manifest.json`.
- After applying V7 bytes in RAM, all HTTPS attempts fail before any ClientHello; server sees only TLS close_notify `15 03 03 00 02 01 00` then phone closes. Pre-patch M1 completes handshakes; close_notify itself is validly written.
- M2 patch 16: `SSLRecordProtocol.write` header @0x5d07 maxLocals 14->28, maxStack 6->8. Patch 17: @0x5df9 `goto_w 0x54be`. Patch 18: handler crypto half @0x54be (324B). Patch 19: output half @0x539d (97B).
- Handler entry checks `this._currentWrite` (field28) `getIVSize()` (slot12) ==4; CBC path reproduces original `aload_2; iload_3; aload 9` then `goto_w 0x5dfd`.
- Initial `_currentWrite` from `SSLRecordProtocol.initialize @0x57b6` is `new SSLConnectionState(OutputStream)`; no `_ivSize` initialization observed (default 0). ConnectionState vtable base=3: slot3=getBulkCipherAlgorithm, slot4=getCipherType, slot9=getHashSize, slot12=getIVSize, slot13=getMAC, slot14=getEncryptor; SSLConnectionState own slots 29-36.
- Patch 18 range overwrites `SSLHandshakeUtilities.writeClientCertificate` header/body too. Patch 21 overwrites TLSCipherSuites add/remove/isCbc/removeAll/prioritize. Patch 23 overwrites SSLCipherSuites getSupportedNoAnon/export/nonExport/FIPS methods.

## Scope (avoid duplicating general M2 diagnosis)
Focus ONLY on:
1. Byte- and stack-level equivalence proof/disproof of M2 write trampoline/handler CBC path vs stock 0x5d15..0x5efb (including method header fields, local indices, exception handler/frame effects).
2. Whether any M2-overwritten method/header can actually run before ClientHello via vtable/overrides, class init/lazy loading, or constructor paths (e.g., TLS10Connection/TLSRecordProtocol/TLSHandshakeProtocol/TLSCipherSuiteFactory, static clinit, write(int,DataBuffer) -> virtual slot8 dispatch, close_notify path).
3. Exact explanation for close_notify-only wire behavior and a concrete fix/test patch if found.

## Constraints
- Offline/read-only only; do not touch phone or live staging server.
- Do not modify git-tracked files; write only your new report.

## Deliverable
`astra_out_js/claude_audit/M2_WRITE_PATH_AUDIT_2026-12-26.md` with exact addresses/bytes, stack traces, and minimal actionable fix or next diagnostic patch.
