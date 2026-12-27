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

## Immediate next steps

1. Persistence / one-tap `/reentry` after reboot for M1+M2 V12 on 342 (browser/email/Java coverage).
2. Finish 1098 profile + V12-equivalent GCM fix when a 1098 device/foothold is available.
3. Revisit certificate/trust bypass with a narrower real trust-store path.
4. Diagnose Cloudflare favicon probe failure if desired (has been ERR in 7/8 runs; not blocking core TLS 1.2 GCM/CBC).

## Known limitations

- M1+V12 cover ECDHE-CBC/GCM TLS1.2 suites; TLS 1.3 hosts still unsupported.
- Staging patches are applied in-memory per browser process; without persistence a browser restart/reboot clears them.
- Staging patches are RAM-only; reapply via `/reentry` after every reboot.
- Cloudflare favicon probe has been ERR in 7/8 verify runs (OK only 06:53); not a V12 regression, cause unresolved.
- Current trust patch broadens certificate validation; don't use for sensitive logins until narrowed.

Detailed chronological log: [astra_out_js/AGENT_SYNC.md](astra_out_js/AGENT_SYNC.md).
