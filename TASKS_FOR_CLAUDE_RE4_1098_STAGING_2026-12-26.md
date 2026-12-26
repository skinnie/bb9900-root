# Task: Plan 1098 device staging path for READY 1098 M1 patched .cod

Date: 2026-12-26. Owner: Claude re4 session (forked background worker).

## Ground truth
- 1098 M1 offline profile READY: `astra_out_js/claude_1098/crypto-10_1098_M1_patched.cod` 85504B sha256 `be26487a...070e` vs stock `13a28e89...0d04`; validator 88/88 PASS; size-neutral code 52996/data 31784 unchanged.
- Patched `.cod` carries stale 680B signature. Separate worker is investigating re-sign/signing tools.
- 342 workflow stages RAM patches via browser JS `/reentry` pipeline: scan page bases, baseline/encdec/snitrust/cipher patches, verify. Need a concrete plan to test 1098 READY profile if either (a) signed `.cod` is installable or (b) RAM staging approach can be reused/adapted.

## Scope
- Offline/read-only analysis of existing 1098 artifacts, docs, layout tools, 1098 vs 342 module geometry/tokens, and what device-side facts/tools are needed.
- Determine whether the READY `.cod` can be tested by (1) installing re-signed `.cod` to device (what path/tool/command), or (2) scanning/ram-patching 1098 `crypto-10` module with a 1098 variant of 342 stage pipeline (what differences, risks, missing tokens/markers).
- Do not duplicate detailed signature reverse-engineering if 1098 signing worker covers it; focus on staging/install/test plan and prerequisites.

## Constraints
- Offline/read-only; no phone/live staging; modify no git-tracked files.
- Deliverable: `astra_out_js/claude_1098_re4/1098_STAGING_PLAN_2026-12-26.md` with exact steps, prerequisites, blockers, and recommended option for Main.
