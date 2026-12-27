# bb9900hack — BlackBerry 9900 research workspace

This repository contains work toward practical, native HTTPS/TLS 1.2 support on
the BlackBerry Bold 9900 (OS 7.1), along with related USB, firmware, app, and
recovery research.

## Current capability (2026-12-27)

- **342 M1+M2 V12 (TLS 1.2 ECDHE-CBC and ECDHE-GCM): verified via `/reentry`.**
  Suites: ECDHE-RSA/ECDHE-ECDSA AES128-GCM-SHA256 (`C02F`/`C02B`) and
  AES128-CBC-SHA256 (`C027`/`C023`), plus fallback AES128-CBC-SHA256 (`003C`)
  and AES128-SHA (`002F`).
- Device run `R0702264` (07:03 UTC): GCM RSA/ECDSA handshakes + encrypted HTTP 200,
  CBC RSA/ECDSA handshakes 200, public Google/GitHub/Example/Wikipedia loads OK.
- Patches are RAM-only per browser process; re-run `/reentry` after reboot/browser restart.
- **Persistence finding (2026-12-27):** a live read of the 342 JVM context showed the hardware
  secure flag is ON (`ctx+0x70=1`) while the software flags are already OFF (`ctx+0x78=0`,
  `ctx+0x79=0`). BORK/volume/property-0x32 unlocking is therefore dead on this device; the
  practical route is the PC-hosted `/reentry` kit after each reboot (true persistence would
  require a boot-chain/bypass). Report: `astra_out_js/PERSISTENCE_RECHALLENGE_2026-12-27.md`.
- **Next milestones:** 1098 profile; tighter certificate/trust handling; TLS 1.3 hosts
  remain unsupported. See [STATUS.md](STATUS.md), [REENTRY.md](REENTRY.md) and
  [astra_out_js/AGENT_SYNC.md](astra_out_js/AGENT_SYNC.md).

## Quick start (BB 9900 / OS 7.1.0.342)

For a normal user with a BlackBerry Bold 9900 on OS 7.1.0.342 and a computer on the
same Wi-Fi:

```sh
git clone https://github.com/skinnie/bb9900-root.git
cd bb9900-root
./reentry/start.sh
```

The script prints a URL like `http://192.168.1.75:8080/reentry?force=1`. Open it once in
the phone's BlackBerry Browser; if the tab closes, reopen the plain URL the script shows
(`/reentry` without `force=1`). Full instructions, troubleshooting, and limitations:
[reentry/README.md](reentry/README.md).

> RAM-only patch session (re-run `/reentry` after reboot), certificate validation is
> bypassed during the session, verified on 342 only. Do not use for sensitive logins.

## Start here

- [rules.md](rules.md) — shared working rules for Main and assistant sessions
- [AGENTS.md](AGENTS.md) — assistant/handoff conventions
- [STATUS.md](STATUS.md) — current state and next milestones
- [REENTRY.md](REENTRY.md) — how to reapply patches on the phone after reboot
- [docs/NEW_BROWSER_REQUISITES_BBOS71.md](docs/NEW_BROWSER_REQUISITES_BBOS71.md) — requisites for a new BBOS 7.1 browser / system HTTPS stack that can pass Cloudflare verification
- [docs/PERSISTENCE_ROADMAP.md](docs/PERSISTENCE_ROADMAP.md) — patched-OS blockers, on-device `/reentry` app plan, and fallback directions
- [docs/ORGANIZATION.md](docs/ORGANIZATION.md) — repository layout roadmap
- [docs/PROTOCOL.md](docs/PROTOCOL.md), [docs/bbdevmgr_protocol_decode.md](docs/bbdevmgr_protocol_decode.md) — USB/protocol notes

## Repository layout

- `apps/` — small on-device app sources
- `src/tls_patch/` — maintained TLS patch builders + staging server snapshot
- `astra_out_js/` — research notes, assistant deliverables, task outputs
- `reentry/` — self-contained easy `/reentry` kit (one-command launcher + test servers)
- `staging_web/`, `tls342/`, `tls12/` — legacy/experimental staging and reference material
- `docs/` — project documentation and organization plan

Local-only material (firmware installers, extracted files, assistant working
mirrors, logs, device dumps, private keys) is intentionally excluded by
`.gitignore` and kept outside version control.
