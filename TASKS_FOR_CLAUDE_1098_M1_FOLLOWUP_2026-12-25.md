# Follow-up — 1098 M1 profile: replace DRAFT/TBD with verified binary offsets

Your report `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_1098_M1_PROFILE.md` is currently marked **DRAFT** and still has `Code Gap / Data Gap = TBD` plus unverified offsets. Main has **not** staged or tested 1098. Do not touch the 1098 device or live `/tmp/opencode/web`.

## Required corrections / completion

1. **Extract actual 1098 module images**
   - Document exact extraction of 1098 `net_rim_crypto-10`, `net_rim_crypto`, `net_rim_crypto-2` (and any prerequisite modules) from actual `7.1.0.1098` COD files.
   - Resolve real code/data gap offsets and sizes for 1098 `net_rim_crypto-10`; no `TBD`/`expected`. Verify code/data file sizes and logical layout with the same parsing tools used for 342 (adapt `parse_cod_modules.py`/type/layout parser if needed).

2. **Verify every 1098 M1 target from the 1098 COD binary**
   - Parse actual 1098 class tables, routine headers, method extents, signatures, and maxStack/maxLocals.
   - Re-verify all EC class ordinals, routine addresses, and module tokens used by crypto10:
     - `ECCryptoSystem.<init>(String)`, `ECKeyPair.<init>(ECCryptoSystem)`, `getECPublicKey`, `getECPrivateKey`, `ECPublicKey.<init>(ECCryptoSystem,byte[])`, `getPublicKeyData(boolean)`, `ECDHKeyAgreement.generateSharedSecret`.
     - Do not infer any offset solely by “+1 from 342”; prove from 1098 binaries and record the source class/routine.
   - Verify the exact patch sites and bytes for every M1 patch:
     - clientHello extension jump/cave, SKE handler branch, clientKeyExchange replacement, `getCipherSuites` high-byte bug/fix, `getKeyExchangeAlgorithm` remap/maxStack, `getConnectionState` defaults/SHA256 branch, priority/raw suites data, SHA256/EC256R1 literals, `verifyCertificateCapabilities` bypass, maxStack/maxLocals headers.
   - Include original bytes, replacement bytes, prechecks, method extents, branch targets, and stack max for each patch.

3. **Prerequisite stage audit (blocking for a real 1098 run)**
   - Explicitly list whether verified 1098 profiles exist for: `scan` anchors/descriptors, `baseline` (TLS1.2 PRF/digest/SHA256 classrefs), `encdec` (explicit-IV CBC), `snitrust` (SNI/SIG/trust), `verify`, and module token mappings.
   - If missing, this is not an M1-ready profile: provide either the exact 1098 extraction/patch table or a concrete list of blockers. M1 is run after these stages, so it cannot be tested on 1098 without them.

4. **Assembler validation**
   - Re-run `m1_assemble_1098.py` against the actual 1098 patched image and provide stack/control checks and byte-for-byte comparison against the patch table.
   - Confirm all 1098 stubs fit within the 360-instruction/1440-byte budget and document needed page tokens/descriptors.
   - Update `tls1098_layout_report.json` and the report status from DRAFT to verified only after all above pass.

Save scratch under `/tmp/opencode/claude_1098/`; append a concise AGENT_SYNC note under `## CLAUDE -> MAIN` with lock `/tmp/opencode/agent_sync.lock`.
