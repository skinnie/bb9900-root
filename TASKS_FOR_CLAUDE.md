# Offline analysis tasks for Claude

Project root:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

Scope: read-only offline static analysis and code review. Do not access USB
devices, the network, or any live system. Do not modify files outside
`astra_out_js/`. Use neutral wording in deliverables ("interface audit",
"memory layout review", "compatibility review", "record layout").

## Current context

- Stock BlackBerry Bold 9900, chevka 7.1.0.342, OSBL 5.1.0.276.
- Browser-process native code execution and KGSL arbitrary kernel read/write
  are confirmed. Controlled kernel-mode ARM code execution is confirmed.
- Known live structures and progress are in:
  - `astra_out_js/KERNEL_RW_ROOT_PROGRESS.md`
  - `FINDINGS_2026-12-22.md`
  - `STATUS.md`
- Last stage logs and generator sources are in `/tmp/opencode/`:
  - `/tmp/opencode/web/dyn_server.py`
  - `/tmp/opencode/stage117_body.js` (working reference)
  - `/tmp/opencode/stage121_body.js` (stalled after READY)
  - `/tmp/opencode/stage122_body.js` (stalled after READY)
  - `/tmp/opencode/stage123_body.js` (corrected next stage; audit before/alongside use)
- Stage 121/122 bug already identified: helper calls used low literals such as
  `0xa000` and `0x11000` as destination addresses instead of `DBUF + ...`
  absolute addresses. Stage 123 uses corrected absolute addresses.

## Task 1 — VFS path-record layout and lookup semantics

Compare the two observed snapshots of the path records:

- `media/mmc` record base `0x60500464` (pre-reboot dump in
  `/tmp/opencode/web/beacons_stage87_success.log`, post-reboot dump in
  `/tmp/opencode/web/beacons_stage120_success.log`)
- `sys/media/mmc` record base `0x605005a4`

Questions:

1. Explain the likely semantics of fields `+0x00`, `+0x04`, `+0x08/+0x0c`
   links, `+0x10`, `+0x14` ELF hash, `+0x18` length, `+0x1c` name pointer,
   `+0x20` mount pointer, `+0x24`, `+0x28`.
2. Explain why changing the `media/mmc` name string and hash in place resolved
   `/tmp/mmc12` before the reboot, but returned `fd=-1` after reboot even though
   the writes and readbacks succeeded.
3. Using offline static analysis of `chevka_extract/chevka_payload.bin` and the
   existing notes, determine whether lookup uses a hash table, tree, or linear
   list, and what additional fields (if any) must be updated together with the
   name/hash/length.
4. Propose a minimal, reversible method to reach the mmc1 mount object
   `0x605004ec` / volume object `0x4af170d0` without opening a `/media/*` path.

## Task 2 — Audit the stage-123 generated ARM stub (before/alongside deployment)

Review `/tmp/opencode/stage123_body.js` and its generated ARM code. Check:

1. All absolute destination addresses are in the browser heap (`DBUF + ...`),
   never low virtual addresses.
2. Every loop has a finite bound for every input; no path can spin forever.
3. Branch offsets, condition codes, stack alignment, and register preservation
   are consistent with the working reference `stage117_body.js`.
4. Code fits in the RX page from `V+0x80` to `V+0x1000` (`< 0xf80` bytes).
5. All temporary writes to the two VFS records are restored unconditionally
   before return, even on failed opens.
6. Report any remaining hazard and give an exact corrected snippet if needed.

## Task 3 — Persistent configuration and module-loading settings

Using only local files and offline static analysis:

- `nvs_original.bin`, `nvs_dump.bin`
- `/tmp/opencode/proptable_stage115.txt`
- `astra_out_js/NATIVE_VFS_NVS_REVIEW.md`
- `chevka_extract/chevka_payload.bin`
- `OSBL_9900_MAP.md`, `HANDOFF_2026-12-19.md`, `COORD.md` as historical context

Questions:

1. Decode the structured NVS tag `0x3c` and other non-trivial tags if possible.
2. Map the property key table handles and the configuration APIs around the
   low-memory table `0xa494`; explain which values are persisted versus
   in-memory only.
3. Trace the application-loading policy getter at `0x401a45a8` and its writer
   sites (`0x4019c89c`, `0x401a016c`, `0x401a01f8`) to identify the actual
   persisted source of those flags.
4. Identify the safest reboot-persistent setting or file-store location to test
   next, with a backup/restore plan and exact expected readback signatures.

## Task 4 — Prioritized, atomic device-test plan

Produce a ranked sequence of small stages (one mutation/probe per stage):

- repair-first steps,
- exact readback checks,
- expected beacon line format,
- rollback action,
- what result selects each next branch.

## Task 5 — Local configuration snapshot parse and hash check (moved from Astra)

Also handle the small offline items from `TASKS_FOR_ASTRA.md`:

- Parse `nvs_original.bin` and `nvs_dump.bin` using the 28-byte header and
  variable-record description in `astra_out_js/NATIVE_VFS_NVS_REVIEW.md`.
- Report header values, checksum validity, and each record's tag, length, and
  bytes (truncate records longer than 64 bytes but report full length).
- Provide a standalone Python 3 parser at
  `astra_out_js/astra_record_parser.py`.
- Verify the ELF-style hash values for `media/mmc`, `sys/media/mmc`, and
  `tmp/mmc12` against `0x0af43183`, `0x01f641f3`, and `0x03644d02`.

## Deliverables

- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_VFS_RECORD_REVIEW.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_STAGE123_AUDIT.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_PERSISTENCE_SETTINGS.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_TEST_PLAN.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/ASTRA_RECORD_REVIEW.md`
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/astra_record_parser.py`
