# Project status

Updated: 2026-12-25

## Milestones

| Area | State | Notes |
| --- | --- | --- |
| 342 M1: ECDHE-RSA/ECDSA AES128-CBC-SHA256 | **Verified (fresh boot)** | Run `R2158372`: scan → baseline → encdec → snitrust → cipher → verify; local :8464/:8465 + public Google/GitHub/Example passed |
| 342 fallback 003C / 002F | **Verified** | :8443 SNI and :8445 plain probes passed |
| 342 M2: AES-128-GCM (`C02F`/`C02B`, optional `009C`) | In progress | GCM crypto/connection-state route validated offline; record-splice candidate under device-loop preparation |
| 1098 M1 profile | In progress | Verified 1098 layout, cave strategy, keyex/ccs/ext partial; remaining token/import work in V7 |
| BoldPodcasts-Native / apps | Partial | Native app work continues separately; system Java TLS path inherits OS patches |

## Immediate next steps

1. Finish M2 record splice candidate (mapped caves, read/write record handler, callability) and device-test on 342.
2. Finish 1098 M1 V7 handler bytes/import-table parser and full patch builder/validator.
3. After M2 passes on 342, verify public sites/apps requiring GCM and update REENTRY docs.
4. Revisit certificate/trust bypass with a narrower real trust-store path.

## Known limitations

- M1 covers ECDHE-CBC suites; GCM/TLS 1.3 hosts still fail until M2/next work lands.
- Staging patches are RAM-only; reapply via `/reentry` after every reboot.
- Some public-site probes (e.g., Cloudflare favicon) can be intermittent; retry before treated as regression.
- Current trust patch broadens certificate validation; don't use for sensitive logins until narrowed.

Detailed chronological log: [astra_out_js/AGENT_SYNC.md](astra_out_js/AGENT_SYNC.md).
