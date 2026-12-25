# bb9900hack — BlackBerry 9900 research workspace

This repository contains work toward practical, native HTTPS/TLS 1.2 support on
the BlackBerry Bold 9900 (OS 7.1), along with related USB, firmware, app, and
recovery research.

## Current capability (2026-12-25)

- **342 M1 (TLS 1.2 ECDHE-CBC): verified from a cold boot** via `/reentry`.
  Suites: ECDHE-RSA/ECDHE-ECDSA AES128-CBC-SHA256 (`C027`/`C023`), plus fallback
  AES128-CBC-SHA256 (`003C`) and AES128-SHA (`002F`).
- Local and public HTTPS probes pass on 342; public site rendering varies by page
  weight and cipher requirements.
- **Next milestones:** M2 AES-GCM suites on 342; verified 1098 profile; tighter
  certificate/trust handling. See [STATUS.md](STATUS.md) and
  [astra_out_js/AGENT_SYNC.md](astra_out_js/AGENT_SYNC.md).

## Start here

- [rules.md](rules.md) — shared working rules for Main and assistant sessions
- [AGENTS.md](AGENTS.md) — assistant/handoff conventions
- [STATUS.md](STATUS.md) — current state and next milestones
- [REENTRY.md](REENTRY.md) — how to reapply patches on the phone after reboot
- [docs/ORGANIZATION.md](docs/ORGANIZATION.md) — repository layout roadmap
- [docs/PROTOCOL.md](docs/PROTOCOL.md), [docs/bbdevmgr_protocol_decode.md](docs/bbdevmgr_protocol_decode.md) — USB/protocol notes

## Repository layout

- `apps/` — small on-device app sources
- `src/tls_patch/` — maintained TLS patch builders + staging server snapshot
- `astra_out_js/` — research notes, assistant deliverables, task outputs
- `staging_web/`, `tls342/`, `tls12/` — staging/reference material
- `docs/` — project documentation and organization plan

Local-only material (firmware installers, extracted files, assistant working
mirrors, logs, device dumps, private keys) is intentionally excluded by
`.gitignore` and kept outside version control.
