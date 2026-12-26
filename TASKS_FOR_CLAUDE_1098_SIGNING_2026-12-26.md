# Task: Unblock 1098 patched-.cod re-sign/signing path (offline)

Date: 2026-12-26. Owner: Claude 1098 session (forked background worker).

## Ground truth
- 1098 M1 offline profile READY: `astra_out_js/claude_1098/crypto-10_1098_M1_patched.cod`, size 85504, sha256 `be26487a26b0c5b91d772a1273c45d8d28cf8047ae1f7d2a59fd81548b27070e`, stock sha256 `13a28e8902761cbe1b2987d6b70d0901efb0f207724b2b8069a76d2e6e200d04`; validator 88/88 PASS.
- It is size-neutral (code 52996/data 31784 unchanged) but carries stale 680-byte signature because code/data bytes were patched. Device staging blocked on downstream re-sign and on 1098 device availability.
- Repo contains prior signed artifacts (`crypto_signed_patched/net_rim_crypto_signed_patched.cod`, `sigtest/out/sigtest-signed.cod`, `nvshack/out/nvshack_signed.cod`) and potentially clue tooling/code under `crypto_signed*`, `sigtest`, `nvshack`, `cert_dump`, docs etc. No signing script was identified yet in quick search.
- 342 M1 patched image also works on device without(.cod) re-sign because device staging patches RAM; 1098 path may need either a signed `.cod` install or similar RAM staging if 1098 device/exploit exists. Investigate both offline.

## Constraints
- Offline/read-only; do NOT touch phone, live staging server, or any live device; no network uploads, no secret extraction.
- Do not modify git-tracked source; put work/report under `astra_out_js/claude_1098/` only.

## Deliverable
Write `astra_out_js/claude_1098/SIGNING_PATH_2026-12-26.md` with:
1. Inventory and exact usage of any existing signing/verification tools/binaries/scripts in repo or host relevant to BB `.cod` signatures (paths, commands, input/output formats).
2. Exact `.cod` signature location/layout and whether/how the 680-byte stale signature in `crypto-10_1098_M1_patched.cod` can be regenerated offline on host (or why not).
3. If re-sign is infeasible, determine whether the READY patched `.cod` can be installed via existing device RAM staging approach (like 342) or another offline path; state what additional device facts are required.
4. A concrete next command/steps for Main to unblock 1098 device staging.
