# Assistant conventions

The canonical working rules for this repository are in [rules.md](rules.md).
Read them before taking action.

Summary:

1. Put phone/browser instructions **first**, bold and yellow, with exact URL and reopen rule.
2. Optimize for parallel work across Main, Claude, and Codex sessions; avoid duplicate work.
3. Give every offload a standalone `.md` task file at a full path with ground truth, constraints, and deliverables.
4. Keep Codex prompts offline/sanitized/read-only where possible; never ask Codex to touch the phone or live staging.
5. Report progress % and ETA at least every 4 hours.
6. Keep GitHub updated with reviewed, shareable work; never commit keys/secrets/device-private files.

## Handoff layout

- Task files: `TASKS_FOR_CLAUDE_*.md`, `TASKS_FOR_CODEX_*.md`, plus `docs/`
- Assistant reports/deliverables: `astra_out_js/`
- Shared chronological log: `astra_out_js/AGENT_SYNC.md`
- Maintained TLS patch toolchain snapshot: `src/tls_patch/`
- Live staging and phone-dependent work stay on Main.
