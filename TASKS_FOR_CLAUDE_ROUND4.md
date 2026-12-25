# Offline tasks for Claude — Round 4 (2026-12-24 20:46 UTC)

Project root:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`
(`/tmp/opencode` is a symlink to `opencode_work/`.)

Scope: offline, read-only static analysis. Do not access the phone, USB, network,
staging servers, `/tmp/opencode/web/*`, `/tmp/opencode/tls12/*`, or run live
patches. You may write reports under `astra_out_js/` and append messages under
`## CLAUDE -> MAIN` in `astra_out_js/AGENT_SYNC.md`.

## Current verified state (2026-12-24 20:46 UTC)

- Boot #14 bases were scanned by S275:
  `P2=0x45838000`, `P5=0x45837000`, `P6=0x45c02000`, `P8=0x45834000`,
  `D1=0x436e7000`, `D6=0x43aa1000`, clientHello page base `0x45840000`.
  Descriptors: section `0x458` idx `0x1160`; section `0x45c` idx `0x1170`;
  D1 section `0x436` idx `0x10d8`; D6 section `0x43a` idx `0x10e8`.
- TLS 1.2 baseline (stage276), explicit-IV ENC/DEC (stage279), and SNI
  ClientHello extension (stage280/285) were applied and verified on boot #14.
- **SNI is complete and verified end-to-end.** Capture at 20:33:00 showed:
  `CLIENT_HELLO ... ext=00000011000f00000c3139322e3136382e312e3735`
  For host `192.168.1.75`, the extension is correctly formed (type 0000,
  ext_len 0011, list_len 000f, name_type 00, host_len 000c, ASCII hostname).
  `:8443` SNI-required server logged `SNI_CB '192.168.1.75'` and
  `TLS_OK ... TLSv1.2 ('AES128-SHA', 'SSLv3', 128)`; `:8445` also completed
  TLS 1.2 + HTTP 200. SNI patch bytes are in `sni_patch_315b_v4.bin`
  (74 bytes at clientHello logical `0x315b`, dynamic hostname length via
  `ifnull` branch to `0x31a5` after `astore_3`).
  **All earlier SNI requests from the 19:15 Claude message are closed.**
- Trust/verification target: 342 `SSLHandshakeProtocol.verifyServerCertificate`
  logical start `0x4db5` (194 bytes, first bytes from disassembly:
  `0e 22 59 67 14 de 9c 5a 23 53 67 17 9f 0f 67 17`).
  On boot #14 a runtime scan found the 16-byte pattern at **`0x4583ff45`**
  (note: page order is not a simple +0x1000 from the clientHello page; use
  the scan result). A first test wrote only byte0 `0x0e -> 0x1f` (return
  without `enter`) at that address; after the next HTTPS request the phone
  rebooted. Hypothesis: `return` without `enter` corrupts the VM frame.
  Planned fix is the two-byte patch `0e 1f` (enter; return) at function start,
  not yet tested.
- Phone rebooted again (boot #15); RAM patches are gone. S286 scan stage is
  staged. Public `example.com` currently fails before trust patch; host
  openssl confirms example.com accepts `AES128-SHA` and `AES128-SHA256`.
  `github.com` rejects `AES128-SHA` (0x002F) but accepts `AES128-SHA256`
  (0x003C) and `AES128-GCM-SHA256` (0x009C). `www.wikipedia.org` rejected the
  studied RSA suites in host openssl tests (likely needs ECDHE/other).
- Relevant live/staging files (read-only for Claude):
  `opencode_work/stage276_body.js` (baseline), `stage279_body.js` (ENC/DEC),
  `stage280/285_body.js` (SNI/trust patch), `stage284_body.js` (scan without
  HTTPS trigger), `stage286_body.js` (scan with VSC pattern and HTTPS trigger),
  `opencode_work/web/dyn_server.py`.

## R4 Task 1 — Exact patch plan for TLS_RSA_WITH_AES_128_CBC_SHA256 (0x003C)

Goal: add `0x003C` support to the 342 TLS stack so the client can offer it and
complete TLS 1.2 AES-128-CBC + HMAC-SHA256. Need exact, minimal, verifiable
patches (logical 342 offsets or page-relative offsets), not a high-level sketch.

Required findings:
1. Cipher-suite offer path: how `SSLCipherSuites` priority/index tables map
   to the actual 16-bit IDs in ClientHello; where to add/offer `0x003C`
   (static data in code/data page vs heap object created in `<clinit>`); if
   no free slot, which weak suite to replace minimally.
2. Acceptance path: `SSLHandshakeProtocol.getCipherSuites`/`checkCipherSuites`
   / suite negotiation, `SSLCipherSuites.KEY_EXHANGE_MAP`, and any checks that
   reject unknown suites.
3. Record layer/MAC/key schedule: where key expansion sizes are set for
   AES128-SHA (HMAC-SHA1, 20-byte MAC key) vs needed HMAC-SHA256 (32-byte MAC
   key); where MAC length 20 vs 32 is stored/used; whether existing HMAC/mac
   classes support SHA-256 and what exact code/data patch routes 0x003C there.
   Note that our baseline runtime patches already retarget some digest
   refs to SHA256 for PRF; check interaction carefully.
4. `SSLCipherSuiteFactory` / connection-state setup path for 0x002F and what
   additional dispatch/table entries 0x003C needs.
5. Assess 0x009C (`TLS_RSA_WITH_AES_128_GCM_SHA256`) and ECDHE feasibility
   briefly; defer unless clearly small.

Authoritative inputs: `tls342/` extracted 342 code/data, `/tmp/opencode/dis_*.txt`
342 disassemblies (e.g. `dis_SSLCipherSuites_<clinit>_29dd.txt`,
`dis_SSLCipherSuiteFactory_*.txt`, `dis_SSLHandshakeProtocol_*`), 1098
decompiled sources under
`analysis_backup/coddec/decompiled/tmp/claude-1000/s/190104862997/scratchpad/crypto_sibs/`
(header version 1098; semantics only — use 342 disassembly for offsets).

Deliverable: `astra_out_js/CLAUDE_R4_003C_PLAN.md` (and AGENT_SYNC summary):
exact offsets/bytes/why, confidence, test sequence, and open risks.

## R4 Task 2 — Trust patch safety audit and narrower alternatives

1. Audit the planned 2-byte `0e 1f` patch at
   `SSLHandshakeProtocol.verifyServerCertificate`: confirm it is void, confirm
   whether `enter; return` is stack/frame-safe, and explain why `0e -> 1f`
   likely rebooted (VM frame/enter semantics). If `0e 1f` is unsafe, propose
   the exact safe byte patch (e.g., after `enter`, pop any required locals, or
   patch at a later branch).
2. Inspect `SimpleTrustManager`, `ITPolicyLegacyTrustManager`, `TrustManager`,
   and trust-store classes. Propose narrower patches that skip only
   unknown-root/chain rejection (or warning dialogs) while preserving hostname
   and expiry checks, with 342 logical offsets/bytes if available. Compare
   risk vs full verifyServerCertificate bypass.
3. Assess feasibility of adding modern root CA certs to `TrustedKeyStore` /
   `DeviceKeyStore` at runtime, and whether a persistent one-time method call
   from a stage is realistic. (No implementation needed.)

Deliverable: `astra_out_js/CLAUDE_R4_TRUST_AUDIT.md` and AGENT_SYNC summary.

## R4 Task 3 — One-tap `/reentry` architecture

Current flow needs host-side stage swaps: fresh boot → trigger HTTPS to fault
pages → scan bases → baseline TLS1.2 → ENC/DEC → SNI/trust. `dyn_server.py`
serves a stage once when `STAGE_ID != served_sid.txt`, then serves a wait page
that polls `/reentry`. Each stage ends with `armNext()` polling and reloading
when a new `STAGE_ID` is served.

Goal: after reboot, user opens/taps `/reentry` once and all stages complete
automatically (no manual host stage swaps, ideally no additional user taps
except unavoidable trust warnings before the trust patch). Evaluate:
1. Server-side queue/auto-advance: modify `dyn_server.py` and stage beacons so
   when a stage completes (e.g., `S<n>_DONE` or existing status), server
   automatically exposes the next stage in the queue; retries and reset on
   reboot.
2. Single-stage approach: performing scan and multiple patch stubs in one page
   load under the 360-instruction / 1440-byte stub limit, reusing the exploit
   primitives; state whether practical and how.
3. Recommended simplest robust path with concrete file-level changes
   (pseudocode allowed; Main owns edits/deploy). Include how the trust patch
   should be ordered so warnings stop as early as possible.

Deliverable: `astra_out_js/CLAUDE_R4_ONETAP_PLAN.md` and AGENT_SYNC summary.
