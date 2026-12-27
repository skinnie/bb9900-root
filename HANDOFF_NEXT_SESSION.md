# HANDOFF — fresh terminal state (2026-12-27 ~07:06 UTC)

## Goal
Real system-wide TLS 1.2/HTTPS on BB 9900 OS 7.1.0.342 (Browser/email/Java, no proxy,
one-tap `/reentry` after reboot). 1098: staging plan only; blocked on 1098 device/foothold.

## Current state — M2 V12 GCM WORKING on device (staging, RAM-only)
- **Root cause fixed:** `TLSHandshakeProtocol.generateKeyMaterial` @0x851e called
  `TLSPRF.getBytes(state.getMACLength())` for MAC keys; GCM has MACLength=0;
  `TLSP_hash.getBytes/xorBytes` guards used `ifle` (len<=0 throws IAE) so GCM aborted
  inside `updateConnectionState` before CCS. Fix = V11 + 2 bytes: `0x8a31` and `0x8a92`
  `0x9e ifle -> 0x9c iflt` (len<0 still throws; len==0 returns byte[0]; CBC len>0 unchanged).
- Candidate `astra_out_js/claude_m2/code_candidate_v12.bin`
  sha256 `595b0a7a751328d982848f9608a2aec6b4671222620510fcaeae6ea169b191eb` (34 patches).
  Builder `m2_build_v12.py`, validator `m2_validate_v12.py` ALL PASS.
- Repo template `astra_out_js/claude_m2/stage_cipher_v12_stageB.js`
  sha256 `b4620d75955829852ff2d41308609d5b63c888cf76be0250033c313ab5cbfa56`.
  Active staging template `/tmp/opencode/web/templates/stage_cipher.js` has same hash.
  It adds M2_SEGS: `P8B+0xbc1`/`P8B+0xc22` = `9c`; `P8B+0x6fe`/`P8B+0x711` = restore
  original generateKeyMaterial PRF calls (idempotent restore of the stale V12a RAM patch);
  checkBytes for both 9c; stub 356<=360.
- Fresh-boot device run 08:27 UTC (`R0823061`) via the repo `reentry/start.sh` kit: all verify probes 200/OK (GCM RSA/ECDSA, CBC RSA/ECDSA, Google/GitHub/Example/Wiki; Cloudflare favicon ERR as usual). Earlier 07:03 UTC run (`R0702264`): `S290_GCM_RSA_XHR_OK 200`, `S290_GCM_ECDSA_XHR_OK 200`,
  `S290_EC_RSA_XHR_OK 200`, `S290_EC_ECDSA_XHR_OK 200`; `GOOGLE/GITHUB/EXAMPLE/WIKI_OK`;
  `CLOUDFLARE_ERR` (Cloudflare favicon probe: ERR in 7/8 verify runs, OK only 06:53;
  not a V12 regression, cause unresolved).
  Captures: `/tmp/opencode/tls12/{proxy8468,proxy8469,proxy8464}.log` +
  `ecgcm_{8466,8467,9464,8465}.log`: full GCM handshake (CKE+CCS+40-byte Finished ->
  server CCS+Finished -> encrypted HTTP req/resp -> encrypted close_notify both directions).
- Report: `astra_out_js/claude_m2/M2_V12_GCM_KEYMATERIAL_2026-12-27.md`.

## Important operational note
- Staging patches modify the live browser process; patched code pages persist across
  `/reentry` runs until the browser/process restarts. New templates must rewrite
  deterministic values at any site previously patched (V12 restores 0x856e/0x8581).
- Staging server PID in `/tmp/opencode/web/dyn_server_v2.pid` on port 8080; template read
  from `/tmp/opencode/web/templates/stage_cipher.js`; no restart needed after template swap.
- Probes: GCM via capture proxies 8468->8466 (ECDHE-RSA-GCM), 8469->8467 (ECDHE-ECDSA-GCM);
  CBC 8464 (proxy->9464 ECDHE-RSA-AES128-SHA256), 8465 (ECDHE-ECDSA-AES128-SHA256).
- Phone `192.168.1.68`; host `192.168.1.75`.

## Persistence direction (2026-12-27)
- **Live re-challenge result (342):** `ctx=[0x47800390]=0x47800398`; `ctx+0x70=1` (hardware secure ON), `ctx+0x78=0`, `ctx+0x79=0` (software flags already OFF), `ctx+0x74=169` (BORK gate range 1..99 -> blocked). BORK 0x9A USB commands returned 0x71; volume D,U,D,U,D + BORKV did nothing. Property 0x32 is a tick offset, not signing. Software unlocking/BORK dead on 342; report `astra_out_js/PERSISTENCE_RECHALLENGE_2026-12-27.md`.
- Patched OS (final aim 1098) is blocked by verified BootROM/SFI verification + per-load COD re-verify; see `docs/PERSISTENCE_ROADMAP.md`.
- On-device patching prototype: `apps/reentry/` (prebuilt 7-part bundle `apps/reentry/prebuilt/reentry.cod`, v1.0.1) runs a localhost `/reentry` server on the phone and shows the URL; it cannot launch Browser because `BrowserSession` is a secure API for unsigned modules (link-time VerifyError). User opens Browser manually to `http://127.0.0.1:8080/reentry?force=1`. Install/upgrade with `bjavaloader -s erase -f reentry` then `bjavaloader -s load ...`. Needs reboot + device test.
- Host kit `reentry/start.sh` remains the verified fresh-boot path (R0823061 all probes passed).

## Next steps (in priority order)
1. Install & device-test `apps/reentry/prebuilt/reentry.cod` on the 342 phone; verify on-device chain works with no host.
2. Test native system-path apps (email/Java Connector.open) on patched 342.
3. BootROM/SFI verifier research only if pursuing zero-touch patched OS; do not flash 1098 until recovery-safe bypass exists.
4. 1098 profile + V12-equivalent GCM when a 1098 device/foothold is available.
4. Read `astra_out_js/AGENT_SYNC.md` tail + `astra_out_js/claude_m2/M2_V12_GCM_KEYMATERIAL_2026-12-27.md`.

## 1098 session addendum (2026-12-27 ~11:50 UTC, offline)
- Offline 1098 M1+M2 combined build: `astra_out_js/claude_1098_m2/crypto-10_1098_M1M2_patched.cod`
  sha256 `eea307e4ce200ceb2de36725b62418c7a86d3602d9af127bd54e3fd392007892`, validator 53/53 PASS.
- 1098 staging payload: `astra_out_js/claude_1098_stage/` — combined target 62 writes/63 chunks,
  31 fixup holes (read donor operands BEFORE writes), 18-marker PAT + S/D calibration, calibrate/emit-plan
  tools, 116/116 verify; M1-only variants `*_m1_*`.
- Signing/patched-OS re-audit: `astra_out_js/claude_1098_signing/` (1098 SFI secure gate `ctx+0x70/0x78`,
  prop 0x32 = tick offset, strict RSA PKCS#1 v1.5 verifier; top untested live test = read ctx flags then
  BORK 0x41/0x43 if ctx+0x70==0).
- Full report: `astra_out_js/1098_NEXT_SESSION_REPORT.md`. User hardware plan: "4 then 2" — offline-only now,
  later non-342 test 9900 to stock 1098 with verified restore path; 342 phone untouched. No 0fca USB attached.
