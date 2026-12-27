# Task — Re-challenge true persistence across reboot (BB 9900; 342 / 1098)

Date: 2026-12-27
Repo: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`
Mode: research / PC-assisted, user wants the "true persistence (survives reboot)" conclusion re-challenged.

**Status 2026-12-27:** JVM secure-flag/BORK/volume hypothesis TESTED and closed on 342: live ctx read shows `ctx+0x70=1` (hardware secure), `ctx+0x78=0`, `ctx+0x79=0`, `ctx+0x74=169`; BORK 0x9A denied (0x71). See `astra_out_js/PERSISTENCE_RECHALLENGE_2026-12-27.md`. Remaining: source of `ctx+0x70` hardware-info byte, boot-chain/SFI parser, PC-tethered/Loader; user accepted PC-hosted easy `/reentry` as practical path.

## Goal

Find any repeatable PC-assisted route to HTTPS/TLS 1.2 persistence across reboot on the 9900
(ideally 1098, minimum 342), or prove with hardware evidence that a specific route is dead.
The user accepts a PC being involved (host flash/loader, tethered boot, serving re-entry, etc.).

Current known state:
- **Per-boot re-entry works:** 342 M1+M2 V12 RAM-staged via host kit (`reentry/start.sh`) or
  on-device app; works until browser process exit or reboot. Fresh-boot host run R0823061 passed.
- **True persistence currently unproven / blocked:** patched SFI rejected at boot; per-load COD
  signature re-verify; RRT/autostart gate; no RIM private keys. See `docs/PERSISTENCE_ROADMAP.md`,
  `CONCLUSIONS_2026-12-18.md`, `bootchain-verification.md`.
- **New lead (user-provided):** `stanw47/Blackberry-9930-Research` (9930 7.1.0.1066 / 5.1.0.699;
  local copies `external_refs/Blackberry-9930-Research/` / `bb9930-research/`) says on 9930 the
  code-signing gate is persistent JVM "secure" property id **0x32** (`secure = (prop32 != 0) ||
  (ctx+0x6C != 0)`); when secure == 0, `Ce_CodeSigning_verify` accepts unsigned modules.
  Our 9900 analysis (`astra_out_js/CLAUDE_PERSISTENCE_SETTINGS.md`) mapped NVS tag 0x32 to a
  clock/time offset — resolve this conflict (property-id vs NVS-tag vs build difference).
- **1098 status:** M1 profile READY offline + M2 GCM port offline ready (see recent
  `astra_out_js/claude_1098*/` reports); no 1098 device/foothold confirmed. 1098 banking on 998
  user 1098 hardware plan.

## Hypotheses to re-challenge (ranked, concrete)

1. **JVM secure flag / property 0x32 (highest leverage).**
   - Disassemble 342 and 1098 SFI to locate `Ce_CodeSigning_verify`, `FUN_40161B9C`-equivalent
     secure getter, and the property read id 0x32; confirm whether the same branch exists on 9900.
   - Identify the backing store and whether a PC (JavaLoader / NV tools / OS-session / debug
     dispatcher cmds 0x3C/0x3D / NVS writes) can clear it persistently.
   - If cleared: test whether patched `net_rim_crypto-10` or an unsigned patched module/autostart
     then loads; test recovery (restore flag) before leaving changed state.
2. **BootROM / SFI SignedFileImage parser edge cases.**
   - Prior test only patched validator functions (`validate_code`, `hash_verify_loop`,
     `Ce_CodeSigning_verify`, secure-API gate) in 5.1.0.276 group `[0x191..0x198]` -> boot reject.
   - Re-test the 2014 PSIRT-style metadata/parser paths *properly*: blank/alter the 56-byte
     root/signature blob (5.1: SFI `0x5C46D8`/`0x5C4710`/`0x5C4730`; 1098: `0x5C4798`/`0x5C47D0`/
     `0x5C47F0`), count fields SFI `0x2B4/0x2B8` (low halves 0x45 / 0x46), hash-table length/pages,
     not-signed/forced-signed paths, coverage/metadata binding. Compare 5.1.0.276 vs 1098 5.1.0.705.
   - Use LDR group flash, pre/post DC CRC checks, stock restore image, one variable per test.
3. **PC-tethered boot / Loader CFP verify decision (PSIRT 000036557).**
   - Study 9930 notes `session23`, `session27`, `session29`, `session30`, `session39`.
   - Test Loader.exe RAM commands (`CMD_WRITE_RAM*`, `CMD_EXECUTE_RAM`) / mode 3 host-verify bypass
     on 9900 where feasible; check whether a PC can load a modified kernel/RAM image each boot
     (tethered persistence: survive reboot by host re-injecting automatically, no NAND change).
   - Explore BootROM channel1 read/exec or eMMC BOOT partitions if needed (research only; avoid
     bricking the working 342 device).
4. **Module-loader / module-store / autostart bypass.**
   - Re-audit whether verifier or policy can be patched in RAM at boot via a pre-boot/loader hook;
     whether `/store` module index or genuine signed-module reuse/downgrade can be abused; RRT gate;
     whether any app auto-start path exists without RRT.
5. **Fallback robustness (not true persistence):**
   - PC host kit per boot already works; optionally make it more automatic (bookmark, short URL,
     ensure server startup), but do not confuse with across-reboot persistence.

## Constraints / safety

- Do not break the working 342 phone; get explicit user go-ahead before any flash/write to its OS
  or module store. Prefer a dedicated test unit.
- One USB agent at a time. External USB SSD holding repo/toolchain has dropped once (RTL9201);
  keep changes committed/pushed (`main`) and avoid touching USB power/cables during work.
- Always have CRC-verified stock restore + recovery (Windows chevka autoloader proven; Linux
  LDR group tooling). Never write NAND on a hunch.
- Rules: `rules.md` (phone/browser instructions first; commit/push; no secrets/firmware blobs unless
  already tracked policy allows).
- User wants evidence, not hand-waving: every hypothesis gets either a device-tested result with
  logs or an explicit missing-prerequisite note.

## Deliverables

- `astra_out_js/PERSISTENCE_RECHALLENGE_2026-12-27.md` (or dated report): test matrix, exact
  offsets/bytes, logs, pass/fail, next steps.
- Tools/scripts for any PC-side probe under repo (no secrets); update `docs/PERSISTENCE_ROADMAP.md`
  and `astra_out_js/AGENT_SYNC.md`.
- If a persistence route works: minimal reproducible procedure + recovery procedure.
