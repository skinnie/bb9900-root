# Task for Claude — official Bold 9900 simulator acceleration harness (offline)

## Ground truth
- Repo: /media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack
- Existing simulator: /media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bbsim
  - Official Bold 9900 simulator 7.1.0.318 under portable Wine, readable `NOTES.md`, `cycle.sh`,
    `run-9900.sh`, `run-9900-nested.sh`, tests in `tests/`, Xephyr :2 on host DISPLAY=:0.
  - Module zip `bbsim/x/Java/net_rim_crypto.cod` contains `net_rim_crypto-10.cod` (91016 bytes:
    44-byte header + 53512 code + 36780 data + 680 tail).
  - Stock 342 logical module: `tls342/net_rim_crypto-10_342_code.bin` (53512) and
    `tls342/net_rim_crypto-10_342_tls12_data.bin` (36780); candidate V8 code:
    `/tmp/opencode/code_candidate_v8.bin` (sha256 82f71c63…95dd2e); Stage-B staged template
    `astra_out_js/claude_m2/stage_cipher_v8_stageB.js`.
  - Local test TLS endpoints already documented in repo/M2 status: 8464/8465 CBC fallback, 8466/8467
    ECDHE GCM (host-side Python SSL).
- Current status: Stage A V8 passes on the real phone; Stage B GCM probe fails before handshake
  completion while CBC fallback passes. We want faster repeatable local validation.

## Objective
Determine whether the official 9900 simulator can load a test copy of the 342 V8 patched crypto module
(or a 318-equivalent patched module) and exercise local TLS 1.2/GCM endpoints, so future M2/GCM changes
can be preflighted without phone trial-and-error. Build a safe, reproducible harness under
`/tmp/opencode/simtest/` or `astra_out_js/claude_sim/`.

## Constraints
- Use only the simulator and local host files/endpoints. Do NOT touch the real phone, `/reentry`
  staging server, live templates/logs, or any device-facing network.
- Preserve the user's simulator baseline: back up any file you replace and restore it when finished;
  do not leave a modified `bbsim/x` or corrupted flash state. Do not run two simulators at once.
- Try non-destructive/copy-based testing first. If modifying `bbsim/x/Java/net_rim_crypto.cod`, keep a
  timestamped backup and validate restore; if boot needs X display, use nested Xephyr :2 or Xvfb.
- You may try loading a test module built from the 342 files and report exactly how far it gets
  (loader/signature/API mismatch vs actual TLS result). No guessing about production readiness.

## Deliverables
1. Report `astra_out_js/claude_sim/SIMULATOR_342_FEASIBILITY_2026-12-26.md`:
   - setup commands, whether patched module boots in 318 simulator, observed errors/log lines,
   - whether local TLS 1.2/GCM handshake can be tested, and what remains incompatible,
   - exact reproducible script(s) under `astra_out_js/claude_sim/` (safe, restore-aware).
2. If a test module/harness works, include raw result logs and a minimal test command.
