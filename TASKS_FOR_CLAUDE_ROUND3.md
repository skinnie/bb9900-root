# Round-3 offline analysis tasks for Claude

Project root:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

Scope: read-only offline static analysis and code review. Do not access USB
devices, the network, or any live system. Do not modify files outside
`astra_out_js/`. Use neutral wording in deliverables ("record-layout review",
"startup data-path audit", "compatibility review", "interface audit").

## Confirmed live facts (latest)

- In-session root primitives are complete: browser native ARM execution,
  KGSL arbitrary kernel R/W, kernel-mode ARM execution, NVS read/write/delete,
  `/store` and `/system` VFS access.
- Persistent writes across a real reboot are proven for:
  - `/store/tmp/p138.txt` and `/store/applications/BP3.cod`
  - NVS tag `8 = 0x53454731` (verified after reboot, then deleted cleanly).
- Unsigned module auto-start is blocked:
  - `BootProbe` module 158 (`uid=0x6B2A91ED`) installed and present in the
    JVM module list, but produced no boot beacon and did not appear in All Apps.
  - Dummy 128-byte signatures for keys `0x33` and `0x545252` were rejected by
    JavaLoader with `0x6f` at the first data chunk.
- `/store/applications/BP3.cod` written to FAT is not auto-loaded or started
  at boot.
- NVS tag `0x32` is a **time offset/counter**, not the signing policy:
  - `0x401a24cc` adds `ctx+0x198/0x19c` (populated from NVS tag `0x32`) to a
    clock value from `0x401a244c`.
  - `0x401a22d0` similarly adds `ctx+0x1a0/0x1a4/0x1a8` (NVS tag `0x31`).
  - The low word of tag `0x32` changes continuously with time.
  - Do not recommend writing tag `0x32` as a signing-policy test.
- Prior Round-2 findings:
  - RRT/auto-start gate: no data-only bypass; AppManager requires key-ID
    `0x545252` presence and CMM verifies RSA signatures.
  - COD verifier: no malformed-signature structural bypass found.
  - Boot-time writable-data consumers: `/store/applications/*.cod` blocked by
    RRT gate; `atom.dat` absent from current `/system` and `/store/system`
    listings; no boot-time script parser found.
  - Browser homepage/config appears to live in BlackBerry databases, not VFS.

Relevant inputs:
- `astra_out_js/CLAUDE_RRT_GATE_REVIEW.md`
- `astra_out_js/CLAUDE_COD_VERIFIER_REVIEW.md`
- `astra_out_js/CLAUDE_BOOT_DATA_CONSUMERS.md`
- `astra_out_js/CLAUDE_NVS_LIVE_MAP.md`
- `astra_out_js/CLAUDE_NEXT_STAGES.md`
- `databases.txt` (database list; Browser Options is DB 0x18, Bookmarks 0x13,
  Folders 0x16, External Bookmarks 0x2e)
- `chevka_extract/chevka_payload.bin` (offline firmware extract)
- `bb9900_root.py` (desktop DB read helpers, COD helpers, JVM Debug helpers)

## Task 1 — Browser homepage / bookmark persistent re-entry audit

Goal: determine whether we can make the BlackBerry browser load our exploit
page after a reboot with minimal user action (one-click re-entry), using
persistent writable state.

Questions:

1. Identify where Browser Options (DB `0x18`), Bookmarks (`0x13`), Browser
   Folders (`0x16`), and External Bookmarks (`0x2e`) are stored physically:
   raw flash database region, NVS, or a VFS file.
2. Reverse-engineer the Browser Options record format enough to locate the
   homepage/start-page/URL fields. Report exact byte offsets, encoding
   (UTF-8/UTF-16), length fields, and checksums if any.
3. Determine whether the browser loads the homepage automatically on launch,
   on browser startup, or only via menu. Note whether a `file:///store/...`
   local HTML page is accepted as a homepage.
4. Identify any native database read/write API (equivalent to the NVS API at
   `0x4024a310`/`0x4024abb4`) that could be called from kernel-mode shellcode
   on-device to modify DB `0x18` without USB/Desktop. Give function addresses,
   argument conventions, and record-update sequence if found.
5. If no device-side DB API is reachable, identify the minimal USB
   Desktop/DFTP write sequence to set the homepage, including backup/restore
   and expected readback.

Deliverable: `astra_out_js/CLAUDE_BROWSER_REENTRY_REVIEW.md`

## Task 2 — Persistent module-signature state question

Goal: determine whether a runtime CMM patch could ever become persistent.

Questions:

1. Does the module store keep a persistent per-module "signature present" or
   "RRT authorized" flag outside the COD file trailer? If yes, where is it
   stored and can it be written by a kernel/API call?
2. Does AppManager re-read signature key IDs from the COD bytes on every boot,
   or from a cached module-store index?
3. Locate the exact CMM branch near `0x401AD9FC` that records "no sig from
   `0x%x`" and the AppManager `missing RRT signature` check. Report exact
   instruction addresses and patch candidates for a runtime-only experiment.
4. State clearly whether patching CMM in RAM can survive reboot or alter
   persistent module metadata.

Deliverable: `astra_out_js/CLAUDE_RRT_PERSISTENCE_ANALYSIS.md`

## Task 3 — Signed auto-start module data-driven launch paths

Goal: check whether any already-RRT-signed auto-start component can be
coerced through writable data to launch the browser or load code.

Candidates to inspect:

- Browser options/homepage (DB 0x18) and browser startup behavior.
- `net_rim_bb_browser` launch-from-URL handlers or service book entries.
- `atom.dat` / `info.mkf` / homescreen / preload files.
- Any signed service that reads a URL, file path, or command from NVS,
  databases, or `/store` at boot and opens it in the browser or executes it.

For each candidate: report exact path/record, consumer component, boot timing,
and whether a writable-data change can trigger browser launch or code loading.

Deliverable: `astra_out_js/CLAUDE_AUTOSTART_DATA_PATHS.md`

## Task 4 — Concrete next-stage plan

Provide a ranked list of 3–5 device/offline tests with:

- exact target addresses/DB IDs/records,
- expected beacon/readback signatures,
- rollback/backup steps,
- go/no-go decision criteria.

Prioritize:
1. Browser homepage/bookmark persistent re-entry,
2. Any device-side DB write API,
3. Runtime CMM patch only if it can reveal persistent metadata.

Deliverable: `astra_out_js/CLAUDE_ROUND3_PLAN.md`
