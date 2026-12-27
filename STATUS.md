# Project status

Updated: 2026-12-27

## Milestones

| Area | State | Notes |
| --- | --- | --- |
| 342 M1: ECDHE-RSA/ECDSA AES128-CBC-SHA256 | **Verified (staging, device)** | Run `R2158372`; retained in V12 run `R0702264` (:8464/:8465 + public OK) |
| 342 fallback 003C / 002F | **Verified** | :8443 SNI and :8445 plain probes passed |
| 342 M2: AES-128-GCM (`C02F`/`C02B`, optional `009C`) | **Verified (staging, cold boot)** | V12 + repo `reentry/start.sh` kit: fresh-boot run R0823061 passed all probes (GCM RSA/ECDSA, CBC RSA/ECDSA, Google/GitHub/Example/Wiki OK) |
| 1098 M1 profile | Offline READY | `astra_out_js/claude_1098/crypto-10_1098_M1_patched.cod` sha256 `be26487a…070e`, 88/88 validator; device residuals remain |
| 1098 M2/GCM port | Offline ported | `astra_out_js/claude_1098_m2/crypto-10_1098_M1M2_patched.cod` sha256 `eea307e4…7892`, 53/53 validator, BBVM oracles pass |
| 1098 staging payload | Offline READY | `astra_out_js/claude_1098_stage/`: writes 62/63 chunks, 31 fixup holes, markers/PAT, calibrate/plan tools, 116/116 verify (M1+M2 and M1-only) |
| 1098 signing / patched-OS re-audit | Offline complete | `astra_out_js/claude_1098_signing/`: 1098 secure gate + strict COD verifier; top live test = read ctx+0x70/78/79; report `astra_out_js/1098_NEXT_SESSION_REPORT.md` |
| BoldPodcasts-Native / apps | Partial | BoldPodcasts 0.5.x uses bundled BoldHTTPS independently; `/reentry` RAM patch covers stock Browser process only |

## Persistence / patching direction (2026-12-27)

- **Patched OS:** blocked by verified boot-chain SFI verification and full-content COD signatures; 1098 re-audit verified strict PKCS#1 v1.5 + secure gate `ctx+0x70/0x78`. **Live 342 re-challenge (2026-12-27):** `ctx+0x70=1` (hardware secure ON), `ctx+0x78=0`, `ctx+0x79=0` (software flags already off), `ctx+0x74=169` (BORK gate needs 1..99 -> blocked). BORK opcode 0x9A returned 0x71; volume D,U,D,U,D + BORKV did nothing. Property 0x32 is a tick offset, not the signing gate; software unlocking is dead on 342. Details: `astra_out_js/PERSISTENCE_RECHALLENGE_2026-12-27.md`. SFI edge-case flash suite still needs a spare 1098 handset.
- **On-device patching:** host `reentry/start.sh` kit verified fresh-boot; `apps/reentry/` on-device app now v1.0.4 (Wi-Fi bind, Copy URL button, EventLogger beacon logs, scan/S292 stub fixes), installed and working in dev; it cannot open Browser directly (BrowserSession secure API). User decision: keep the PC-hosted `/reentry` kit and make it easy (auto-start + bookmark/homepage), while true across-reboot persistence remains research-only.
- **Fallback:** host relay/proxy or new browser/app TLS library (`docs/NEW_BROWSER_REQUISITES_BBOS71.md`).

## Immediate next steps

1. Keep the verified **342 + PC `/reentry` kit** as the daily working setup. Scope confirmed: the RAM patch covers the **stock Browser process only**; BoldPodcasts 0.5.x works independently via its bundled BoldHTTPS TLS; other apps (Hyperion/Opera Mini) need app-local TLS or a real OS-wide solution.
2. Optional creature comfort on 342: finish/polish the on-device `apps/reentry/reentry.cod` app (v1.0.4 exists) to drop the PC requirement per boot.
3. **1098 bring-up on a spare/test 9900 only:** offline M1+M2 COD + staging payload + exploit constants are ready, but 1098 has no device-tested foothold/staging run yet. Verify restore path first; do not flash the only working 342 phone.
4. Patched-OS / root persistence stays research-only: BootROM/SFI verifier + per-load COD re-verification + hardware secure flag (`ctx+0x70=1`) block it on 342; 1098 has the same class of gates.
5. Narrower certificate/trust path; confirm Cloudflare favicon probe (not blocking).

## Known limitations

- M1+V12 cover ECDHE-CBC/GCM TLS1.2 suites; TLS 1.3 hosts still unsupported.
- Staging patches are applied in-memory per browser process; without persistence a browser restart/reboot clears them.
- Staging patches are RAM-only; reapply via `/reentry` after every reboot.
- Cloudflare favicon probe has been ERR in 7/8 verify runs (OK only 06:53); not a V12 regression, cause unresolved.
- Current trust patch broadens certificate validation; don't use for sensitive logins until narrowed.

Detailed chronological log: [astra_out_js/AGENT_SYNC.md](astra_out_js/AGENT_SYNC.md).

## 1098 offline exploit constants (2026-12-27)

- Browser/JSC/OWK/mod3 verified same codebase/bug across 342 and 1098 (`astra_out_js/1098_BROWSER_FEASIBILITY_2026-12-27.md`).
- 1098 exploit constants + KGSL wrappers + kernel `/dev/null` read slot derived offline:
  `astra_out_js/claude_1098_exploit/1098_EXPLOIT_CONSTANTS.md` / `.json` (reproducible script).
- Adapted 342-stage template scaffold in `astra_out_js/claude_1098_exploit/templates_1098/` (not device-tested; see README for remaining 1098 server/write-flow integration).
