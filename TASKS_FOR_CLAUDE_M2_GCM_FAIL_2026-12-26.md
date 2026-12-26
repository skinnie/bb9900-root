# Task for Claude — offline M2 V8 GCM handshake failure root-cause (342)

## Ground truth (read-only context)
- Repo: /media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack
- Stage A (V8 relocated/compact build, GCM dormant) PASSED device S290: all 28 V8 patches applied;
  local ECDHE-CBC endpoints 8464/8465 returned HTTP 200; capture showed complete TLS1.2 handshake.
- Stage B (same V8 code + in-place priority data `{0xC02F,0xC02B,0xC027,0xC023}` at data offset 0x378)
  was just tested on device:
  - `S290_EC_RSA_XHR_OK status=200` (8464, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256)
  - `S290_EC_ECDSA_XHR_OK status=200` (8465, TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256)
  - `S290_GCM_RSA_XHR_ERR Error: NETWORK_ERR: XMLHttpRequest Exception 101` (8466,
    ECDHE-RSA-AES128-GCM-SHA256)
  - `S290_GCM_ECDSA_XHR_ERR Error: NETWORK_ERR: XMLHttpRequest Exception 101` (8467,
    ECDHE-ECDSA-AES128-GCM-SHA256)
  - public site probes also failed (servers likely selected offered GCM suites).
- Server-side Python SSL logs for 8466/8467 show:
  `TLS_ERR ('192.168.1.68', ...) SSLZeroReturnError(6, 'TLS/SSL connection has been closed (EOF) ...')`
  — client connected, server began TLS handshake, then client closed before completing handshake.
- Key files:
  - `astra_out_js/claude_m2/m2_handlers.py` (GCM/branch/record handlers)
  - `astra_out_js/claude_m2/m2_gcm_routines.py`, `m2_gcm_bytecode.py`, `m2_patch_image.py`
  - `astra_out_js/claude_m2/m2_candidate_v8_manifest.json` (28 patches), `m2_validate_v8.py`
  - `astra_out_js/claude_m2/M2_V8_IMPLEMENTATION_2026-12-26.md`, `M2_V8_RELOCATION_2026-12-26.md`
  - `astra_out_js/claude_m2/stage_cipher_v8_stageB.js`, `stage_verify_stageB.js`
  - `astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md`, `CLAUDE_M2_GCM_342_PATCH_TABLE.json`

## Objective
Find the likely bytecode-level cause of the Stage-B-only GCM handshake failure and produce an offline
corrected patch candidate / exact change list if possible. Focus on paths that are dormant in Stage A
and only reached once C02F/C02B are offered: priority/connstate GCM routing, getKeyExchangeAlgorithm
cave, GCM write-record encryption/authentication path, read-record/GCM decrypt/tag path, GCM record
framing, and suite-selection/cipher-state transitions. Check against the actual TLS 1.2 server flight
for ECDHE_RSA/ECDSA GCM and BBVM operand/branch semantics.

## Constraints
- Stay strictly offline/read-only with respect to the device, browser, live staging server, logs, and
  active templates. Do not touch `/tmp/opencode/web`, phone, or live servers.
- You may write own scratch/scripts under `/tmp/opencode/claude_m2_gcm_fail/` and a report/json under
  `astra_out_js/claude_m2/` only if needed; do not modify active candidate/templates unless tasked.
- Use existing validators / add an offline reproducer or targeted bytecode simulator if useful.

## Deliverables
1. Concise report: most probable root cause(s), ranked with exact byte offsets / method / bytecode.
2. Evidence: offline checks or deterministic trace explaining why it fails only after Stage B.
3. If confident, exact corrected patch bytes/manifest delta and offline validation results.
4. Append findings to `astra_out_js/claude_m2/GCM_STAGEB_FAIL_AUDIT_2026-12-26.md`.
