# Follow-up offline analysis tasks for Claude

Project root:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

Scope: read-only offline static analysis and code review. Do not access USB
devices, the network, or any live system. Do not modify files outside
`astra_out_js/`. Use neutral wording in deliverables ("module-loading
compatibility review", "startup data-path audit", "record layout review",
"interface audit").

## Current state / why these tasks

- Stock BB 9900, chevka 7.1.0.342 / OSBL 5.1.0.276.
- Browser-process native code execution, KGSL arbitrary kernel R/W, controlled
  kernel-mode ARM code execution, live NVS read/write/delete, and `/store`
  + `/system` VFS access (with USB mass storage disconnected) are confirmed.
- The `/store` alias failure after reboot was caused by USB mass storage
  holding the user-store partition on the host; with USB disconnected the
  alias works and `/store` enumerates normally.
- Unsigned user modules install and run, but auto-start is denied:
  - `BootProbe.cod` (built with `rapc`, `RIM-MIDlet-Flags-1: 1`) installed via
    both USB JavaLoader and OTA; `bb9900_root.py jvm-modules` shows it as
    module 158 (`uid=0x6B2A91ED`).
  - It produced no boot-time HTTP requests and did not appear in All Apps.
  - Historical event-log evidence on this platform: `CMM: ... no sig from
    0x545252` followed by `AppManager: module ... missing RRT signature`.
  - A second module (`BootProbe2`) with dummy 128-byte signatures for keys
    `0x33` and `0x545252` was rejected by JavaLoader at the first data chunk
    with `0x6f`.
- Four VFS path-cache nodes were enumerated live:
  `sys/net`, `media/usd`, `media/mmc` (`/store`), `sys/media/mmc` (`/system`).
  There is no separate VFS mount for the JVM module store or databases.

Relevant files:
- `astra_out_js/KERNEL_RW_ROOT_PROGRESS.md`
- `astra_out_js/CLAUDE_PERSISTENCE_SETTINGS.md`
- `astra_out_js/CLAUDE_VFS_RECORD_REVIEW.md`
- `OSBL_9900_MAP.md`
- `NOTES.md` (sections on nvshack auto-start, COD signatures, module store)
- `external_refs/Blackberry-9930-Research/notes/session05-code-signing-wall.md`
- `external_refs/Blackberry-9930-Research/notes/session33-jvm-linktime-secure-api-enforcement.md`
- `external_refs/Blackberry-9930-Research/notes/session34-jvm-runtime-access-control.md`
- `/tmp/opencode/web/beacons_stage111_success.log` (live NVS cache dump)
- `/tmp/opencode/proptable_stage115.txt` (live property key table)
- `chevka_extract/chevka_payload.bin` (offline firmware extract)
- `bb9900_root.py` (`cod-info`, `cod-strip`, `cod-sign` helpers)

## Task 1 — RRT / auto-start gate audit

Locate and explain the exact checks behind the `missing RRT signature`
decision in the 9900 firmware:

1. Find the code/strings for the AppManager startup decision and the
   `0x545252` ("RRT"/"TRR") key requirement.
2. Determine whether the check is:
   - cryptographic signature verification,
   - a signature-table key-ID presence check after an earlier verification
     pass, or
   - controlled by an additional policy/config/DB flag.
3. Determine whether any **persistent** setting (IT policy record, NVS tag,
   property-table handle, database record, module metadata field) can satisfy
   or bypass the check for an unsigned module.
4. Check whether the check applies to all startup tiers, or whether any tier
   or module category (e.g., system module flag, library, resource module)
   is exempt.
5. Report exact VAs / payload offsets, function signatures, and any conditions
   that could be changed data-only.

## Task 2 — COD signature verifier compatibility audit

Review the JVM/COD signature verification path used on this firmware:

- Entry points already noted in project notes: `Ce_CodeSigning_verify`
  (`0x401AD42C` on 5.1.0.276), `verifySigsBeforeLoad` (`0x401ACEA0`),
  `hash_verify_loop` (`0x401AC46C`), `validate_code` (`0x4018D210`),
  `module_loader_with_verify` (`0x401AC538`), linker secure-API gate
  (`0x401E68A4`).
- Compare with `bb9900_root.py cod_parse_sigs` / `cod_build_sigs` format
  (128-byte signature blocks: `{u16 count=1, u16 siglen=132, u32 keyid,
  128-byte sig}` appended before 8-byte zero pad).

Questions:

1. Is there any malformed-signature case that is accepted while still exposing
   a key-ID entry (`0x545252`) to the AppManager presence check?
2. Are signature lengths/counts/order fully validated?
3. Does the `AllowUnsigned` policy path skip cryptographic verification when
   signatures are present, or only when the signature list is empty?
4. Are there any key-ID/signature-type confusion bugs (e.g., unknown key IDs,
   truncated records, duplicate key IDs, zero-length records)?
5. Provide a concrete test COD recipe if a plausible structural bypass exists,
   or state clearly why no data-only bypass is possible.

## Task 3 — Boot-time writable-data consumer audit

We can persistently write files under `/store` (FAT, mmc1) and `/system`
(FAT, mmc2). Identify any boot-time consumer of writable data that could be
influenced for persistent execution or configuration change:

- Browser startup/homepage/config files (search firmware strings for browser
  config/cache paths and any writable location).
- `/store/applications/*.cod` (observed as JAR bundles) and any installer or
  scanner that reads that directory at boot.
- `/store/appdata/rim/homescreen/*.dat`, `/store/system/*`, `/store/certs/*`,
  `/system/info.mkf`, `/system/preloadcontrol.bak`,
  `/system/preloadresult.lst`, `/store/home/user/system/*`.
- Any startup script/config parser that loads a file from these locations and
  can alter code loading, startup app list, or native behavior.

For each candidate, report: file path, consumer component, boot timing,
expected format, whether data-only influence is plausible, and risk/rollback.

## Task 4 — Live NVS/config mapping

Use the live NVS cache dump in
`/tmp/opencode/web/beacons_stage111_success.log` (records are 2-byte aligned;
header at `+0x1c`, length `0x344`) and the property table in
`/tmp/opencode/proptable_stage115.txt`.

1. Decode the structured record tag `0x3c` (length `0x130`) and other non-trivial
   tags (`0x24`, `0x48`, `0x20`, `0x29`, `0x04`, `0x45`, `0x2b`, `0x1a`, `0x1b`,
   etc.).
2. Identify any tag or property that affects module loading, auto-start,
   startup tiers, debug mode, or policy.
3. Confirm the live NVS cache records vs the older `nvs_original.bin` /
   `nvs_dump.bin` snapshots and flag discrepancies.
4. Report the safest persistent write target, if any, with exact record bytes
   and readback signature.

## Task 5 — Atomic next-stage plan

Give a short ranked sequence of device stages for after USB is disconnected:

- one mutation/probe per stage,
- exact readback beacons,
- restore/rollback action,
- what result selects each next branch.

Include a marker-file persistence check under `/store/tmp` as a baseline if
useful, but prioritize paths that could lead to reboot-persistent execution or
control.

## Deliverables

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_RRT_GATE_REVIEW.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_COD_VERIFIER_REVIEW.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_BOOT_DATA_CONSUMERS.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_NVS_LIVE_MAP.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_NEXT_STAGES.md`
