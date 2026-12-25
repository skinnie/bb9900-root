# Extra offline task for a separate Claude session — 2026-12-25 02:10 UTC

**Do NOT redo Round 5.** The five items in `TASKS_FOR_CLAUDE_ROUND5.md` are already
assigned to another Claude session that owns `astra_out_js/AGENT_SYNC.md`:

1. one-tap browser/EGL/memory crash audit, 2. ECDHE/ECDSA + AES-GCM/CBC suite plan,
3. trust-store narrowing / modern roots, 4. TLS 1.3 verdict, 5. regression/test matrix.

This file contains only the additional, non-overlapping work.

Scope: offline / read-only static analysis. Do not touch the live phone, the staging
server, the running logs, or `astra_out_js/AGENT_SYNC.md` (the Round 5 session writes
there). Write only your report file below. Do not duplicate any Round 5 topic; if a
finding crosses into one, note the cross-reference and stop there.

## Task: independent audit of the already-landed TLS 1.2 patches

The patches are live and verified end-to-end (`0x003C` + SNI + trust), but they are
hand-assembled bytecode. Independently review them against the decompiled 342
classes/binaries for correctness, edge cases, and latent regressions. Another pair
of eyes is worth more than more forward planning.

Files to read (read-only):
- Live stage templates: `/tmp/opencode/web/templates/`
  - `stage_baseline.js` (S287), `stage_encdec.js` (S288),
  - `stage_snitrust.js` (S289 — SNI v5 + `signature_algorithms` + trust `0e 1f`),
  - `stage_cipher.js` (S292 — `0x003C` literal `SHA256` header, cipher/MAC switches,
    `getPriority`/`getKeyExchangeAlgorithm` patches),
  - `stage_scan.js` (S286 — base discovery), `stage_verify.js` (S290 — probes).
- Decompiled 342 references: `/tmp/opencode/analysis_backup/coddec/decompiled/`
  (including `/tmp/opencode/analysis_backup/coddec/decompiled/tmp/claude-1000/s/190104862997/scratchpad/crypto_sibs/`
  with `TLSHandshakeProtocol.java`, `TLSCipherSuiteFactory.java`,
  `SSLConnectionState.java`, `SSLCipherSuiteFactory.java`).
- 342 images: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/`
  (`net_rim_crypto-10_342_code.bin`, `net_rim_crypto-10_342_data.bin`).
- Prior node: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/FINDINGS_2026-12-24.md`
  (section "Final milestone update") and `tls342/TLS342_SNI_NOTES.md`.

Check in particular:
1. **SNI v5 (`stage_snitrust.js`)**: logical `0x315b` ClientHello/SNI writer,
   `bipush 17` extensions length at `0x3167`, `a1 1a` at `0x319b` -> sigalgs writer at
   `0x31b6` (`000d 0004 0002 0401`, `sipush` operands little-endian) -> `a1 cd` back
   to `0x31a5`. Verify extension-length arithmetic, handshake/record length fields,
   behaviour for long hostnames (`len+17`, extension length 16-bit limit), and
   whether the reused catch-handler bytes could ever be live.
2. **`0x003C` SHA-256 path (`stage_cipher.js`)**: literal header `[06,00,24,d8]` at
   `D1+0xab0`, `"SHA256\0"` at `D1+0xab4`, `getConnectionState` block at logical
   `0x705b` (`bipush 32` + `ldc 0x15c0`), cipher/MAC switch entries, KEX map,
   `getPriority`, `getKeyExchangeAlgorithm`, static array slot. Look for remaining
   hardcoded MAC-length `20` / SHA-1 assumptions in the record layer (TLS 1.2
   `0x003C` uses a 32-byte MAC and 16-byte explicit IV), certificate/Finished length
   handling, and whether any other `getConnectionState` callers still assume
   `0x002F`.
3. **Explicit-IV enc/dec (`stage_encdec.js`)**: per-record IV handling, first record
   vs subsequent records, fragmentation, read-ahead/large records.
4. **Trust bypass (`0e 22` -> `0e 1f`)**: confirm only `verifyServerCertificate`
   is short-circuited and list the side effects (e.g. does anything rely on the
   method having populated fields before returning?); this is a correctness audit
   only — the narrower-patch design belongs to Round 5 Task 3, so just cross-reference.
5. **Idempotency / re-entry**: applying the stages on already-patched RAM (bases
   rediscovered with the `VSC=CH-0xbb` fallback) - any patch that is not idempotent
   or that can corrupt state on a retry?

Deliverable:
- `astra_out_js/CLAUDE_EXTRA_LANDED_PATCH_AUDIT.md`
  - Ranked findings (Critical / High / Medium / Low / Info), each with exact file +
    logical offset or method, evidence from the decompiled 342 code, and a concrete
    suggested fix (no code edits applied).
  - A short "checked, no issue found" list so Main knows the coverage.
  - A 5-line summary at the top for quick reading.

Do not modify any file other than your report. No live device or staging actions.
