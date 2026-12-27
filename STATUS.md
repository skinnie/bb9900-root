# Project status

Updated: 2026-12-27

## Milestones

| Area | State | Notes |
| --- | --- | --- |
| 342 M1: ECDHE-RSA/ECDSA AES128-CBC-SHA256 | **Verified (staging, device)** | Run `R2158372`; retained in V12 run `R0702264` (:8464/:8465 + public OK) |
| 342 fallback 003C / 002F | **Verified** | :8443 SNI and :8445 plain probes passed |
| 342 M2: AES-128-GCM (`C02F`/`C02B`, optional `009C`) | **Verified (staging, cold boot)** | V12 + repo `reentry/start.sh` kit: fresh-boot run R0823061 passed all probes (GCM RSA/ECDSA, CBC RSA/ECDSA, Google/GitHub/Example/Wiki OK) |
| 1098 M1 profile | In progress | Verified 1098 layout, cave strategy, keyex/ccs/ext partial; remaining token/import work in V7 |
| BoldPodcasts-Native / apps | Partial | Native app work continues separately; system Java TLS path inherits OS patches |

## Persistence / patching direction (2026-12-27)

- **Patched OS:** blocked by verified boot-chain SFI verification and per-load COD signature re-verification; no offline re-sign (RIM keys unavailable). 1098 has the same gates. See `docs/PERSISTENCE_ROADMAP.md`.
- **On-device patching:** host `reentry/start.sh` kit verified fresh-boot; on-device `apps/reentry/` localhost server app prototype built (`apps/reentry/prebuilt/reentry.cod`) — pending one-time USB install + device test.
- **Fallback:** host relay/proxy or new browser/app TLS library (`docs/NEW_BROWSER_REQUISITES_BBOS71.md`).

## Immediate next steps

1. Install and device-test the on-device `apps/reentry/reentry.cod` app (one-time USB install; then no host needed per boot).
2. Test native system-path apps (email/Java `Connector.open`) on the patched 342 phone.
3. Patched-OS direction stays research-only (BootROM/SFI verifier audit; do not flash 1098 until a recovery-safe bypass exists).
4. 1098 profile + V12-equivalent GCM fix when a 1098 device/foothold is available.
5. Narrower certificate/trust path; confirm Cloudflare favicon probe (not blocking).

## Known limitations

- M1+V12 cover ECDHE-CBC/GCM TLS1.2 suites; TLS 1.3 hosts still unsupported.
- Staging patches are applied in-memory per browser process; without persistence a browser restart/reboot clears them.
- Staging patches are RAM-only; reapply via `/reentry` after every reboot.
- Cloudflare favicon probe has been ERR in 7/8 verify runs (OK only 06:53); not a V12 regression, cause unresolved.
- Current trust patch broadens certificate validation; don't use for sensitive logins until narrowed.

Detailed chronological log: [astra_out_js/AGENT_SYNC.md](astra_out_js/AGENT_SYNC.md).
