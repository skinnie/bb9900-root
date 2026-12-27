# HANDOFF — fresh terminal state (2026-12-27 ~06:22 UTC)

## Goal
Real system-wide TLS 1.2/HTTPS on BB 9900 OS 7.1.0.342 (Browser/email/Java, no proxy, one-tap `/reentry` after reboot).
1098: staging plan only; blocked on 1098 device/foothold.

## Current state
- Active diagnostic staging template: `/tmp/opencode/web/templates/stage_cipher.js`
  hash `ffe2149c4c130c862c3c88f854b61857f813bc48aab872a20569b68dcb174f12`.
  It is V11 with a **GCM-branch-only marker** in write part1 at 0x54c2:
  non-GCM records follow stock path; GCM write branch sends 5-byte raw header
  `16 03 03 00 10` to field24 then returns (no real Finished). Purpose: prove whether
  the GCM write handler is reached or failure is earlier (generateEncryptor etc).
- Repo V11 (non-diagnostic) is at commit `531749d` (`astra_out_js/claude_m2/...`),
  candidate `23e612e109c27a69…`, template `7e646161…`, `m2_validate_v11.py` PASS.
  V11 moved callable GHASH/readTag/readOpen to existing class18 static entries.
  **V11 still failed GCM with capture: CKE+CCS then close, no Finished bytes** at 06:04.
- Staging server patched `compute_bases` (repo `src/tls_patch/web/dyn_server_v2.py`
  and `/tmp/opencode/web/dyn_server_v2.py`): when scan marker `VSC != 0`, derive
  `CH = VSC + 0xbb` (fixes stale CH marker `0x479491c2` that caused S289 deadbeef).
  Server restarted PID in `/tmp/opencode/web/dyn_server_v2.pid` on port 8080.
- Phone stopped polling after server restart (~06:20). Needs one fresh open:
  `http://192.168.1.75:8080/reentry?force=1` (reboot if browser frozen). Do NOT press
  force again during run; if page closes/reloads use plain `/reentry`.

## What to observe on next run
- Beacons: `S286_CH` should equal (VSC address + 0xbb - 0x1c2) or scan VSC=0 fallback;
  S289_STATUS should show `st=600d0001`; S292_STATUS `st=600d0001` with stub 342.
- S290 expected:
  - If capture `proxy8468.log` / `proxy8469.log` shows a **C>S len=5 `1603030010`**
    IPv4 record after CCS, the GCM write handler entry IS reached -> failure is later in
    GCM handler (engine/IV/AES/CTR/GHASH/output writes). Then move marker deeper
    (after engine/IV fetch, after AES, after CTR, after GHASH, before output).
  - If NO 5-byte marker: write() aborted before part1 -> most likely `generateEncryptor`
    threw (hashSize !=0 -> CBC branch on raw AES engine). Test by unconditionally
    returning NullEncryptor in patched generateEncryptor (or guard on getIVSize==4).
- GCM probes currently use capture proxies 8468->8466, 8469->8467; CBC 8464/8465.
- Local servers logs: `/tmp/opencode/tls12/{proxy8468,proxy8469,ecgcm_8466,ecgcm_8467}.log`.
- Staging server logs: `/tmp/opencode/web/{served,beacons,dyn_server_v2}.log`.

## Key files
- V11 builder/validator: `astra_out_js/claude_m2/m2_build_v11.py`, `m2_validate_v11.py`,
  `m2_handlers.py`, `m2_record.py`, `m2_splice_v3.py`, `m2_gcm_routines.py`.
- Baseline/status: `astra_out_js/AGENT_SYNC.md`, `astra_out_js/CLAUDE_M2_V4_STATUS.md`,
  `astra_out_js/claude_m2/M2_V11_STATIC_ENTRY_RELOC_2026-12-27.md`.
- M1 base for offline emit: `/tmp/opencode/code_patched_cur.bin` (regenerable from repo).
- Phone: `192.168.1.68`; host: `192.168.1.75`.

## Advice for fresh session
Read this file + `astra_out_js/AGENT_SYNC.md` tail; ignore older V8-V10 assumptions
except V10 params/connstate fixes (retained in V11). Do not trust stale V9/V10
conclusions about static-entry failure without checking the marker result.
