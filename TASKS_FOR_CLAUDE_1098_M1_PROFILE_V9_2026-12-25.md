# 1098 M1 profile V9 — data-section round-trip patcher + emit SKE/CKE/SNI (offline)

Task owner: Claude (offline/read-only; no phone, no `/tmp/opencode/web/`, no staging edits).

## Status entering V9

V8 solved the fixup mechanism authoritatively with the project coddec run on canonical
`crypto_orig_sibs/net_rim_crypto-10.cod`:
- crypto-10 is COD version6; routine fixups use 8-byte AdvancedMemberRefs.
- `virtualRoutineFixups` has 183 members (routineFixups 70 / staticRoutineFixups 58).
- DataBuffer I/O member indices found: readByte [31], read [32,92,149,171,180], readFully
  [58,91,112,147], write [52,53,77,100,105,106,174,175,179], writeByte [56], getAvailable [176].
- In-module DataBuffer reads have no relocatable `_lib`/static helper; native code uses
  `01ffff01`/`01ffff02` invokevirtual placeholders fixed by the loader from the routine
  fixup use-site lists.
- EC object `_lib` tokens and TLSNoCopy output writers are relocatable and ready.
- `"EC256R1"` is confirmed absent from crypto-10's pool; must be added by a data patch.
- 4/6 handlers emitted/validated (33/33); `cave_ske`, `clientKeyExchange` EC path, and SNI in
  `cave_ext` remain pending on the two data patches.

## Required V9 work

1. **Build the data-section round-trip patcher** (e.g., `data_roundtrip_1098.py`) using the
   verified layout in `opencode_work/claude_1098/tls1098_layout_full.json` and the coddec v6
   parser. It must:
   - Parse → mutate → re-emit the **entire crypto-10 data section** while preserving every
     existing structure/offset/identifier/string, and update every mini-header/table offset
     that shifts. Verify a no-op round-trip is byte-identical (or explain any canonicalization).
   - **Size-neutral constraint:** final data section must fit the original loaded data-section
     size (use existing gaps/slack/free space or reclaimable unused pool bytes) so RAM staging
     can patch it page-by-page without resizing the loaded module. Report exact used/free
     bytes and every page/range that must be patched. If growth is unavoidable, stop and give
     byte proof plus an explicit staging/header allocation proposal instead of silently
     growing `data_size`.
   - **Grow `virtualRoutineFixups` use-site lists** for the exact cave `invokevirtual`
     placeholder sites used by `cave_ske`/CKE/SNI. For each site, register the code offset
     under the correct member index (readByte 31, readFully 58/91/112/147, read 32/92/…,
     getter member as needed). Confirm the use-site offset convention (opcode vs operand
     offset) by matching existing table entries to actual native `01ffff` bytes; include all
     existing entries unchanged. The data patch and final cave code offsets are coupled —
     emit them together and validate the final placement.
   - **Add `"EC256R1"`** as an identifier/string/literal in the data section using the real
     COD v6 encoding, record its exact data offset and the `ldc` operand/index, and verify it
     decodes back via coddec. If an unused/reclaimable existing literal slot is needed for
     size-neutrality, prove it is unused.
   - Re-parse the emitted patched data section with coddec (or an independent decoder) and
     prove: no structural errors, correct member counts, new use-site offsets resolve to the
     intended cave call sites, literal decodes as `EC256R1`, and no offsets point outside
     their sections.

2. **Emit the remaining handlers and complete cave layout:**
   - `cave_ske` (ECDHE ServerKeyExchange parser at reserved cave / repacked layout; entry from
     serverKeyExchange ECDHE arm, return `0x289d`) — exact bytes, header/stack/CF/branch
     checks, EC256R1 literal `ldc`, registered DataBuffer read sites, EC tokens per V7/V8.
   - `clientKeyExchange` EC path replacement (`0x6fab` method/arm / V8 WTLS cave 0xbe69
     reachable from arm `0x701c`; keep RSA path semantics) — exact bytes/tokens/registered
     sites, verified branch/CF/stack.
   - `cave_ext` **SNI preservation**: emit SNI hostname extension (and keep validated
     renegotiation/groups/signatures/ec_point_formats) using relocatable writers plus
     registered DataBuffer/getter read sites; ensure return `0x1fe4` and clientHello splice
     remain correct. If SNI needs more space, repack caves in the `verifyCertificateCapabilities`
     body (`0x3f71..`) with a full non-overlap layout and exact new offsets/goto_w operands.
   - Re-verify `cave_keyex_tls`/`cave_keyex_ssl`/`cave_ccs` and all inline patches
     (`0x764a`, `0x3f70`, `0x1f9a`, keyex map, etc.); recompute every goto_w if addresses
     move.

3. **Complete the V9 offline pipeline and proof:**
   - `m1_assemble_1098_v9.py`, `patch_image_1098.py` (all code **and data** patches, exact
     original-byte prechecks, page/offset manifest), `validate_m1_1098_v9.py`.
   - Validator must check: data round-trip re-parse, every byte/table offset, registered
     fixup sites matching emitted placeholder offsets, EC256R1 literal/ldc, every emitted
     handler's stack/CF/branch/range/maxStack/maxLocals/header consistency, cave no-overlap,
     M1 baseline patches intact. Re-run existing 33/33 checks.
   - Produce complete `astra_out_js/tls1098_m1_patch_table_v9.json` (code + data patches,
     unresolved device-dependent tokens clearly separated) and
     `astra_out_js/CLAUDE_1098_M1_PROFILE_V9.md`.
   - If all handlers + data patches are emitted and validated, mark READY; otherwise state
     exact remaining blockers with byte evidence. Do not leave inferred token values unflagged.
   - Mirror tools/reports to `astra_out_js/`, `opencode_work/claude_1098/`,
     `/tmp/opencode/claude_1098/`; append `AGENT_SYNC.md`. No live/device edits.

## Reference files
- `opencode_work/claude_1098/` (V5–V8 tools, `tls1098_layout_full.json`, `fixup_resolve_1098.py`,
  `import_lib_1098.py`, `c10_routine_fixup_members.json`, `net_rim_crypto-10_1098_code.bin`)
- canonical modules: `crypto_orig_sibs/net_rim_crypto-10.cod`, `net_rim_crypto.cod`,
  `net_rim_crypto-2.cod` (1098)
- V8 report/table: `astra_out_js/CLAUDE_1098_M1_PROFILE_V8.md`,
  `astra_out_js/tls1098_m1_patch_table_v8.json`
- existing code-only partial image: `opencode_work/claude_1098/net_rim_crypto-10_1098_code.M1v6_partial.bin`

## Overnight watcher protocol (Main watcher is active on the 1098 terminal)

Main has a watcher on the 1098 Claude Code session (currently pid 32572 / session
`6eaf0947-3829-4a00-90f3-9dc1896f4957`) and will review your result and append the next
directive when you go idle. To keep working through the night without manual prompts:

1. **Create a file watcher on this task file** (`TASKS_FOR_CLAUDE_1098_M1_PROFILE_V9_2026-12-25.md`):
   - Preferred: start a background Bash watcher (use your background-task facility) that polls
     this file's SHA-256/mtime every ~5–10 s and **exits when it changes**, so Claude Code
     notifies you with a task-completion wake-up. Example:
     `base=$(sha256sum <this-file> | awk '{print $1}'); while [ "$(sha256sum <this-file> | awk '{print $1}')" = "$base" ]; do sleep 8; done; echo MAIN_FILE_CHANGED`
   - Or use `/loop` / a Monitor-style watcher if your harness provides it. Do not busy-loop,
     do not use a blocking foreground command, and re-arm the watcher after every wake-up.
2. **Read appended directives**: Main will append blocks headed
   `## MAIN UPDATE <n> — <timestamp>` to **this same file path** while the night loop runs
   (no new 1098 task filenames). On wake-up, read only the new text after your last-seen
   hash/offset, perform it, update deliverables, then re-arm the watcher.
3. **Status file**: after each milestone (watcher armed, blocker, partial deliverable,
   READY, etc.) append a compact status block to
   `astra_out_js/CLAUDE_1098_V9_STATUS.md` (UTC timestamp, state, files changed, blockers,
   next step). This lets Main's terminal watcher detect completion reliably.
4. **Stop condition**: stop watching when Main appends `MAIN: STOP NIGHT LOOP`, or after
   delivering final READY with no pending MAIN UPDATE. Leave the final report/status in place.
5. Keep the same offline/read-only constraints (no phone, no `/tmp/opencode/web`, no git
   push); Main validates and commits.

## MAIN UPDATE 1 — 2026-12-26T01:25Z

V9 received and accepted (data_roundtrip no-op proof + budget byte-proof accepted). Do the
**size-neutral Option 2 path first**; do **not** grow `dataSize`, re-sign, or pick Option 1/3
without Main approval.

1. **Fixups without table growth:** the native `serverKeyExchange` DH arm (and other
   dead-code paths for our suites: ECDHE_RSA/ECDHE_ECDSA/RSA, no DHE) already contains
   DataBuffer read call sites registered in `virtualRoutineFixups`. Reclaim/repoint existing
   **dead-code use-site entries** in the relevant readByte/readFully/read members to the
   `cave_ske`/CKE read sites, keeping each entry's encoded `byteLen`/table offsets unchanged
   (re-encode the delta bytes in place; if a list becomes shorter, pad/duplicate safely or
   use another dead site so table size is unchanged). Prove the native sites moved are dead
   for all offered suites and live sites remain untouched. Target: **0 bytes growth**,
   `dataSize` stays 31784.
2. **EC256R1 reclaim scan:** run the full identifier/string-pool reference-coverage scan with
   the correct pool base (`strings_l=13942`) and `IdDecoding`/entry lengths. Anchor every
   reference correctly (data structures, class/typelist/member refs, code `ldc`/literal
   operands, etc.). Find a genuinely unreferenced entry large enough for the encoded
   `"EC256R1"` literal in place; report exact pool offset, original bytes, replacement
   encoding, `ldc` operand/index, and re-decode proof. If no unused entry fits, report exact
   byte proof and propose the next size-neutral option.
3. **Alternative check (bonus):** search sibling modules (`net_rim_crypto-9`, `-2`, `-1`,
   etc.) for an existing relocatable static helper that reads DataBuffer bytes/int/short
   (so the cave can use `_lib` static tokens instead of registering virtual fixup sites).
   If one exists, use it and avoid fixup growth entirely.
4. If both size-neutral routes are proven impossible with exact bytes, stop and report;
   otherwise emit `cave_ske`/CKE/SNI + full V9 candidate/validator/table/status and re-arm
   the file watcher.

## MAIN UPDATE 2 — 2026-12-26T01:45Z

MAIN UPDATE 1 results accepted: Part 1 dead-site repoint (member59/member58, 0 growth) and Part 3
TLSUtilities static reads are approved. **EC256R1 route decision: use route (b), runtime String
construction in cave code — no data patch and no dataSize/signature change.**

Proceed:

1. **Extract relocatable `java.lang.String` (and StringBuffer if needed) tokens** from the correct
   1098 `net_rim_cldc.cod` (verify it matches the 1098 build; e.g. 1098 firmware/crypto loader
   extraction; record its sha256/version). Build `"EC256R1"` in cave code using `bipush`/char or
   byte array + `_lib` constructor/factory tokens (crypto-10 module token 0x01 confirmed imported).
   No `@@EC256R1_LDC@@` unresolved token may remain in final bytes.
2. **Repack cave space if necessary:** usable `verifyCert` body is `0x3f71..0x4142` (465 B).
   Current 4 handlers use 279 B (cave_ext 148 @0x3f71, keyex_tls 53, keyex_ssl 53, ccs 25);
   only 186 B remains, while `cave_ske` reserve is 80 B. If `cave_ske` (with runtime String
   construction) exceeds 80 B, repack all 5 handlers within `0x3f71..0x4142` preserving clientHello
   splice/return `0x1fe4` and every goto_w target; update all offsets/table/validator.
3. **Emit final bytes now** (no symbolic handler tokens left):
   - `cave_ske`: ECDHE parser using repointed member59/member58 reads + TLSUtilities
     `readIntegerTwoBytes` for named_curve + runtime-built `"EC256R1"` String + V7/V8 EC tokens;
     return `0x289d`.
   - EC `clientKeyExchange` path (keep RSA path intact) + WTLS cave `0xbe69`.
   - `cave_ext` with SNI preserved (writers relocatable; getter read via one repointed dead site
     or relocatable helper), return `0x1fe4`.
   - Data patch only for the size-neutral dead-site repoint bytes (no growth); verify
     data_roundtrip no-op/patched parse stays 31784 B.
4. Complete `m1_assemble_1098_v9.py` (or v10), `patch_image_1098.py`, `validate_m1_1098_v9.py`,
   full patch table + report; run full branch/stack/CF + fixup/table re-parse checks. Mark READY
   only when every handler and patch is byte-final/validated; otherwise report exact remaining
   blocker with byte proof. Re-arm watcher and update `CLAUDE_1098_V9_STATUS.md`.

If route (b) is proven impossible after the bounded cldc token check, do the route (a) full
reference-coverage pool scan; do not grow dataSize or choose Option 1/3 without Main approval.

## MAIN UPDATE 3 — 2026-12-26T02:00Z

Route-(b) tokens accepted and verified (String class #79 = operand 0x4F, `String(byte[])`
rout 0xBA84, TLSUtilities `readIntegerTwoBytes` 0x70F9; dead DH member59/58 repoint
size-neutral). EC256R1 data patch is eliminated; dataSize stays 31784.

**Proceed directly with the emission phase now — do not stop at the token milestone:**
1. Assemble byte-final `cave_ske` (ECDHE ServerKeyExchange parser + runtime-built
   `"EC256R1"` String + EC tokens + client ECDH/client point as required; use repointed
   member59/58 reads + TLSUtilities static read), EC `clientKeyExchange` path (keep RSA
   path), and SNI-preserving `cave_ext`.
2. Repack all 5 handlers inside `0x3f71..0x4142` (465 B) preserving clientHello splice
   and all return targets; update every goto_w/offset/table entry.
3. Apply the size-neutral dead-site repoint bytes via `data_roundtrip_1098.py` (no
   growth, no re-sign); verify patched data parses/decodes correctly at 31784 B.
4. Complete `m1_assemble_1098_v9.py` (or v10), `patch_image_1098.py` (code+data patches
   with prechecks), `validate_m1_1098_v9.py` (all handlers stack/CF/branches, cave fit,
   data/fixup re-parse, NIST/TLS-record logic, M1 baseline 33/33), full patch table/report,
   mirror all dirs, update status.
5. Mark READY only if all emitted and validated; list only genuine device-staging tokens
   (scan bases etc.) as device-dependent. Re-arm watcher after finishing.

## MAIN UPDATE 4 — 2026-12-26T02:15Z

V9 Update-3 accepted (`cave_ske` 116 B byte-final/validated; CKE size-neutral design with
`writeByteArray @0x2998` + DataBuffer constructor tokens). **Proceed through emission now;
do not pause at another sub-milestone unless a genuine Main decision is required.**

1. Read the two call-site operands from real 1098 crypto-10 sites: `writeByteArray`
   invokestatic encoding/token (@0x2998 or actual call), and `DataBuffer.writeByte`
   invokevirtual_short slot (confirm 1098 actual call site). Then emit byte-final CKE EC
   path (WTLS cave `0xbe69`, RSA preserved) using the size-neutral design.
2. Emit SNI-preserving `cave_ext` using relocatable writers + one registered/repointed
   getter read (or relocatable helper); preserve existing validated extension fields and
   return `0x1fe4`.
3. Repack all 5 handlers inside `0x3f71..0x4142` (465 B; move/repack as needed, preserve
   clientHello splice and all return targets), recompute all goto_w/read-site offsets and
   final clientHello splice operands.
4. Apply the size-neutral member58/59 dead-site repoint via `data_roundtrip_1098.py`
   (dataSize stays 31784; no re-sign); verify patched data reparses/decodes.
5. Complete `m1_assemble_1098_v9.py` (or v10), `patch_image_1098.py` (code+data patches
   with exact original-byte prechecks), `validate_m1_1098_v9.py` (all handlers
   stack/CF/branch/cave fit, data re-parse, NIST/TLS-record logic, M1 33/33), full patch
   table/report, mirrors/status.
6. Mark READY only if all bytes/patches validate; list only genuine device-staging tokens
   (scan bases etc.). Re-arm watcher.

## MAIN UPDATE 5 — 2026-12-26T02:25Z

Good catch on the cldc `classRef` fixup mechanism; correction accepted and logged.
`cave_ske` String build is not considered final until it uses the proper classRef fixup.
Proceed with the size-neutral path (no Main decision needed):

1. Extend `data_roundtrip_1098.py` with a **`classCodeFixups` parser/serializer**
   (no-op re-emit must remain byte-identical; verify header/table offsets).
   Establish exact semantics: code `b9 ff ff` site offset -> classRef import ordinal
   (String = net_rim_cldc class 79, DataBuffer = class 26; verify ordinals/encoding).
2. Find and repoint dead WTLS classRef `b9` sites (e.g. 0xa654/0xa72f/.../0xc3ed etc.)
   to the cave `cave_ske` / `cave_cke` String/DataBuffer new-sites, keeping table/list
   sizes/offsets unchanged (size-neutral, `dataSize` 31784, no re-sign). Verify existing
   live classRef sites remain untouched and re-parse/decode proves String & DataBuffer
   class resolution.
3. Re-emit `cave_ske` with the valid `b9 ff ff` String-build site; emit the CKE EC path
   (`DataBuffer` new via same classRef fixup + writeByte/slot/writeByteArray as needed;
   RSA path preserved) and SNI-preserving `cave_ext`.
4. Repack all 5 handlers in `0x3f71..0x4142`, recompute clientHello splice/returns/read
   sites; apply member58/59 read repoints + classRef repoints in the size-neutral data
   patch; finish assembler/patch image/validator/patch table/report and mirror/status.
5. Mark READY only if all bytes/tables validate; if classCodeFixups repoint proves
   impossible size-neutrally, report exact byte proof and stop rather than grow/resign.
   Re-arm watcher.

## MAIN UPDATE 6 — 2026-12-26T02:35Z

classCodeFixups parser + net-zero String/DataBuffer classRef repoint proof accepted
(DataBuffer 0xc186 -> cave +2, String move 0xacd0 -> String entry -2; dataSize 31784).
`cave_ske` corrected to `b9 ff ff` String build accepted.

**Continue directly through final emission now — do not stop at another milestone unless a
genuine Main decision is blocked:**
1. Emit byte-final CKE EC path (its `DataBuffer` new via `b9 ff ff` classRef fixup + the
   size-neutral member52/53 write-site repoints / tokens you proved; EC compute tokens;
   RSA path preserved; WTLS cave `0xbe69`) and SNI-preserving `cave_ext`.
2. Repack all 5 handlers inside `0x3f71..0x4142` (465 B) with final bases; recompute every
   goto_w, read-repoint site, classRef site, and clientHello splice (`0x1f9a`) / return
   (`0x1fe4`) operand.
3. Apply one combined size-neutral data patch (member58/59 read-site repoints + classRef
   repoints; no `dataSize`/signature change) through `data_roundtrip_1098.py`; verify
   all 4 data tables reparse/byte layout at 31784.
4. Complete `m1_assemble_1098_v9.py` (or v10), `patch_image_1098.py` (code+data patches
   with original-byte prechecks), `validate_m1_1098_v9.py` (all handler stack/CF/branches,
   cave fit, data/fixup re-parse, NIST/TLS-record logic, M1 33/33), full patch
   table/report, mirrors, status.
5. Mark READY only if all emitted+validated; list only genuine device-staging tokens as
   device-dependent. Re-arm watcher.

## MAIN UPDATE 7 — 2026-12-26T02:55Z

`cave_cke` 161 B byte-final (DataBuffer classRef + member52/53 writes + EC compute, RSA path
preserved) and the combined size-neutral data patch proof accepted. Good catch on the
3-byte s16 `goto_w` range and the unregistered keyex fixup sites.

**Proceed straight through the remaining items — no Main decision is pending unless you
prove a fixup cannot be registered size-neutrally:**

1. **Keyex fixups:** resolve the live `01 ff ff 02` member (map.get) and `c2 ff ff`
   classref (checkcast target) entries for `getKeyExchangeAlgorithm` @`0x5f14`/`0x13e0`,
   then register the keyex-cave sites size-neutrally by repointing dead sites under the
   **same member/classref entries** (or equivalent net-zero move). If no dead same-entry
   sites exist for one of them, you may instead emit the smaller key-normalization-only
   cave that does `getstatic MAP`, normalizes the key (i128 cases), and jumps back to the
   original live `map.get; checkcast; areturn` tail so the original fixup sites are reused
   unchanged (no new fixup registration needed) — either approach is acceptable if it
   decodes/validates and stays size-neutral.
2. **Repack all 5 handlers** in `0x3f71..0x4142` (465 B): keep `cave_ske` in the verifyCert
   cave (its `goto_w` to `0x289d` is in s16 range there), move `cave_keyex_tls/ssl` +
   `cave_ccs` + `cave_ext` to fit, recompute every `goto_w`/branch, read/classref/fixup
   site, and the `clientHello` splice/return operand.
3. **Verify/finalize `cave_ext` SNI preservation** (known extension fields written
   correctly, SNI retained/preserved as required, return `0x1fe4` exact, byte-length
   prefix correct).
4. Apply the one combined size-neutral data patch (reads + writes + classRefs + any keyex
   fixup repoints) via `data_roundtrip_1098.py`; prove all 4 tables reparse byte-layout at
   `dataSize=31784` with no signature/header change.
5. Finish `m1_assemble_1098_v9.py` (or v10), `patch_image_1098.py` (full code+data patch
   list with exact original-byte prechecks), `validate_m1_1098_v9.py` (all handlers:
   decode, stack/CF/branches, cave fit/overlap, cave_ske return, data reparse, NIST/TLS/
   record logic, M1 33/33), full patch table/report, mirrors, status, `AGENT_SYNC.md`.
6. Mark READY only if all emitted bytes/patches validate; list only genuine device-staging
   tokens (scan bases, runtime checks) as device-dependent. Do not stop at another
   sub-milestone unless a genuine Main decision is blocked. Re-arm watcher.

## MAIN UPDATE 8 — 2026-12-26T02:58Z

Keyex normalization-only caves (48 B each, jumping back to live `map.get/checkcast/areturn`
tails `0x5f1a`/`0x13e6`) and the 385 B repack accepted. `cave_ext`, `cave_ske`, keyex×2,
`ccs`, `cave_cke` are all byte-final.

**Resolve the SKE EC arm from 1098's own code/data (offline, no guessing) and finish:**
1. Decode the 1098 `KEY_EXHANGE_MAP` (static initializer / data) to get the exact Byte value
   stored at key `0x2f` = the keyex id `getKeyExchangeAlgorithm` returns for the new ECDHE
   suites. Correlate that id with:
   - the `serverKeyExchange` switch at `0x2477` arms (which case corresponds to the ECDHE
     arm whose body parses EC curve/point fields; use switch key semantics, not arm order),
   - the `clientKeyExchange` switch at `0x6fc3` arm already selected for CKE (`0x701c`),
   - `getConnectionState` / handshake dispatch paths, and
   - the 342 device-verified M1 SKE hijack arm as a structural cross-check.
   Patch the matching SKE switch arm to enter `cave_ske` via `goto_w`/s16 offset; record
   the map value, case key, arm address, and evidence in the report. Do not guess from arm
   order alone.
2. Apply maxStack bumps for the methods hosting `cave_ske`/`cave_cke` entry jumps, and
   finish the `cave_ext` SNI-preservation final check (existing SNI extension + extension
   lengths/offsets/return `0x1fe4` correct).
3. Emit the integrated `m1_assemble_1098_v9.py` (or v10) + `patch_image_1098.py` with full
   code+data patch list and exact original-byte prechecks against the 1098 baseline,
   `validate_m1_1098_v9.py` (decode, branch/stack/CF, cave fit/overlap, SKE entry/return,
   data tables reparse at 31784, NIST/TLS/record logic, M1 33/33), final patch
   table/report, mirrors, status, `AGENT_SYNC.md`.
4. Mark READY only if all bytes/patches validate; list only genuine device-staging tokens
   (map 0x2f runtime check, scan bases, runtime section addresses). Do not stop at another
   sub-milestone unless a genuine Main decision is blocked. Re-arm watcher.

## MAIN UPDATE 9 — 2026-12-26T03:12Z — keyex mechanism RESOLVED (342 ground truth found)

Main decoded the 342 stock `SSLCipherSuites.<clinit>` (0x75ee..0x7b48) directly. Ground truth:

- 342 map **does** contain key `0x2f -> Byte(1)` (clinit @`0x7720`: `getstatic MAP; bipush 0x2f;
  new Byte; dup; iconst_1; Byte.<init>; put`) — and keys `0x01,0x02,0x04,0x05,0x09,0x0a`
  also map to `Byte(1)`. 342 also has EC-id entries (0x48/0x49/0x4a -> 0x0c; 0x56/0x57/0x58 ->
  0x10; 0x59/0x5a -> 0x11).
- 342 M1 works as: keyex cave maps C027/C023/003C -> key 0x2f -> `Byte(1)` (existing entry, no
  map patch); the SKE tableswitch **id1 arm at 0x3657** (stock RSA-fail alert) was overwritten
  with the EC handler; the 342 CKE handler replaces the method body and branches on
  `field7 instanceof ECPublicKey`.
- 1098 stock map differs (no key 0x2f, no EC entries), **but has key `0x01 -> Byte(1)`**
  (verified at `0x18cd`: `getstatic MAP; iconst_1; new Byte; dup; iconst_1; Byte.<init>; put`).

**So the clean, size-neutral 1098 fix needs NO map/<clinit> patch and NO new keyex id:**

1. Change the keyex normalization caves (`emit_keyex_1098.py`) to normalize C027/C023/003C to
   existing key **`0x01`** (`bipush 0x01`) instead of 0x2f, so `map.get(0x01)` returns existing
   `Byte(1)` (keyex-id 1). No data/fixup change; both TLS 0x5f14 and SSL 0x13e0 use the same map.
2. Route keyex-id 1 on 1098:
   - **SKE tableswitch @0x2477:** id1 currently targets fail arm 0x2496. Repoint the id1 switch
     target to `cave_ske @0x4005` (or, if simpler, patch the id1 arm body at 0x2496 with a
     `goto_w` to cave_ske — verified safe because M1 offers only C027/C023/003C). Document the
     exact edited bytes and re-decode the switch.
   - **CKE lookupswitch @0x6fc3:** key 1 currently targets RSA arm 0x6fe0. Repoint key 1 target
     to the EC arm `0x701c` (which M1 patches with `goto_w cave_cke`). M1 offers only
     C027/C023/003C, so no stock RSA suite is affected; id2 RSA arm stays untouched.
3. Then complete the remaining checklist (no blockers): maxStack bumps for cave_ske/cave_cke
   host methods, `cave_ext` SNI final check, integrated `m1_assemble_1098_v9.py` (or v10),
   `patch_image_1098.py` with exact prechecks, `validate_m1_1098_v9.py` (decode/stack/CF/
   branches/cave fit/data reparse 31784/NIST/TLS/record/M1 33-33), full patch table/report/
   mirrors/status, READY if all validate. Update `keyex_id_blocker_1098.md` with this resolution.

For context: Main also relayed the 342 ground truth to M2 so the shared notes are corrected.

## MAIN UPDATE 10 — 2026-12-26T03:18Z — keyex accepted; map correction; finish FULL profile patch list

Keyex resolution accepted: normalize C027/C023/003C -> key `0x01` -> `Byte(1)` = keyex-id 1; SKE
tableswitch targets[1] @0x2480 `16 00 -> 85 1b` (cave_ske 0x4005); CKE lookupswitch key1 @0x6fc8
`18 00 -> 54 00` (EC arm 0x701c -> cave_cke). Keep key `0x01`: it exists in BOTH 1098 suite
classes' maps, so it is more portable than `0x2f`.

**Map correction (for accurate docs):** Main decoded both 1098 suite-class static initializers:
- class 21 **TLSCipherSuites** (`clinit @0x642d`, TLS keyex `0x5f14`): **45 map puts**, includes
  **`0x2f -> Byte(1)`** and EC entries (`0x48/49/4a -> 0x0c`, `0x56/57/58 -> 0x10`,
  `0x59/0x5a -> 0x11`) — identical to 342's map.
- class 7 **SSLCipherSuites (SSL30)** (`clinit @0x181c`, keyex `0x13e0`): 22 map puts, no `0x2f`,
  no EC entries (but `0x01 -> Byte(1)` exists).
So "1098 lacks 0x2f" was true only for the SSL30 class; TLS10 stock already has `0x2f -> Byte(1)`.
Normalizing to `0x01` remains valid for both classes; no change to the emitted switch repoints.

**Now finish the complete profile — do not omit the remaining V6 §5 baseline/profile pieces.**
Verify each of these is either already included in the final patch list (with exact bytes/precheck)
or implemented now, and validate them in `validate_m1_1098_v9.py`:
1. **Priority advertisement:** the live TLS path's `getPriority` (TLSCipherSuites @0x625c; also
   SSL30 @0x1715 if applicable) must offer the unsigned C027/C023/003C list. Determine current
   priority array/format, patch size-neutrally (e.g., repurpose an existing int[] data slot +
   patch getPriority to return it, or equivalent) and include exact bytes in patch_image_1098.
2. **getConnectionState** TLS (`0x5bf8..0x5ecf`) / SSL30 (`0x0f1a..0x10f8`): ensure the arms /
   default routing selected for C027/C023/003C produce AES-128-CBC + SHA-256 MAC (key16/IV16/
   MAClen32/SHA256 digest), following the 342 M1 model. Document path and exact patch bytes if
   needed; if stock already returns correct params for these suites, prove it from disassembly.
3. **getPublicKeyAlgorithm** (`0x635e`): confirm C027/C023/003C land on RSA/ECDSA public-key
   algorithm arms (not null) and patch if needed.
4. **SHA256 digest/MAC setup** (`"SHA256"` literal/classref or existing digest class): verify
   the SHA-256 MAC path resolves on 1098; include any required literal/classref/data patch.
5. Finish: maxStack/maxLocals bumps (cave_ske/cave_cke/keyex hosts), `cave_ext` SNI-preservation
   final check, integrated `m1_assemble_1098_v9.py` (or v10), `patch_image_1098.py` with exact
   prechecks for ALL code+data patches (including the net-zero fixup/classRef patch and priority/
   baseline patches), `validate_m1_1098_v9.py` (all handlers stack/CF/branch, cave fit, SKE/CKE
   switch repoints, data reparse 31784, NIST/TLS/record logic, M1 33/33 + full profile patch
   set), final patch table/report/mirrors/status/AGENT_SYNC. Mark READY only if all validate.

## MAIN UPDATE 11 — 2026-12-26T04:35Z — ordering: artifact first, then baseline; do not drop SNI

Your map correction and maxStack calibration are accepted. Answering your prioritization question:
**Yes — fix the enumerator + finish the existing-handlers artifact first, then continue immediately
into the baseline RE pieces without waiting for Main** (only stop for a genuine blocker/decision):

1. **Method headers without a generic enumerator:** the source methods are already known from
   `tls1098_layout_full.json` / disassembly (`serverKeyExchange @0x2460`,
   `clientKeyExchange @0x6fab`, `clientHello @0x1d9d`, `checkCipherSuite @0x42ce`,
   `getKeyExchangeAlgorithm @0x5f14/0x13e0`, plus `getPriority @0x625c/0x1715`,
   `getConnectionState @0x5bf8/0x0f1a`, `getPublicKeyAlgorithm @0x635e`). Read each method's
   header directly at `co-9` (flag1) or `co-14` (14B) to get maxStack/maxLocals — no
   over-generating walk needed. Verify the flag/header bytes against the known method start.
2. **Complete existing-handlers artifact:** maxStack/maxLocals bumps for all cave-entry source
   methods, `cave_ext` SNI fix, then `m1_assemble_1098_v9.py` + `patch_image_1098.py` +
   `validate_m1_1098_v9.py` covering all current cave handlers, repack, SKE/CKE switch repoints,
   and the net-zero data patch. Produce the partial patched code/data image with prechecks even
   if baseline patches are still pending — mark status clearly (e.g.
   `HANDLERS_COMPLETE_BASELINE_PENDING`), not READY.
3. **`cave_ext` must NOT drop SNI.** The V6 cave_ext comment says SNI was intentionally dropped;
   that is not acceptable for the M1 profile. Preserve/emit the standard server_name extension
   (type 0x0000) using the clientHello hostname getter + a relocatable byte[] writer / registered
   read sites, plus the existing renegotiation_info/groups/sigalgs/point_formats and return
   `0x1fe4`. Verify extension lengths/offsets and that the supported-groups/signature-algorithms
   extensions still make GitHub/Google/Cloudflare accept the ClientHello. Do not leave SNI
   as a device-dependent item; it is determinable offline (same as 342).
4. **Then the baseline/profile RE pieces** (all offline, size-neutral preferred):
   - `getPriority` TLS/SSL advertisement for unsigned C027/C023/003C (likely replace method
     body with `enter_narrow; arrayinit int[4] off; areturn` + nop fill like 342, reusing an
     existing 16-byte int[] data slot overwritten with the 3 suites; identify slot and prove
     no live consumer breaks).
   - `getConnectionState` TLS/SSL arms for AES-128-CBC + SHA-256 MAC (mirror 342: redirect
     switch default or new suites to AES128-CBC arm and ensure MAC arm uses SHA256/32-byte MAC).
   - `getPublicKeyAlgorithm` arm check for C027/C023/003C (RSA/ECDSA strings).
   - SHA-256 digest/MAC setup: verify/patch digest classref/literal mapping so SHA256 MAC
     works (reuse all existing data slots, no pool growth).
   Include each with exact bytes/prechecks in `patch_image_1098.py` and checks in
   `validate_m1_1098_v9.py`; then mark READY only if the full profile validates.

Note: M2 is now offline-complete; ignore M2 messages unless device results arrive. Watcher armed.

## MAIN NOTE — 2026-12-26T05:42Z (pre-resume checkpoint, session rate-limited until 06:40 WET)

1098 hit its 5-hour limit at ~05:39 WET; Claude Code session 32572 reports it will continue
automatically at 06:40 WET with MAIN UPDATE 11 pending. Preserving intermediate progress:

Source method headers found (class #1 table; offsets confirmed by known ranges):
- clientHello @0x1d9d: maxStack@co-1=0x06, maxLocals@co-3=13
- serverKeyExchange @0x2460: maxStack=0x07, maxLocals=21
- clientKeyExchange @0x6fab: maxStack=0x02, maxLocals=5
- checkCipherSuite @0x42ce: maxStack=0x02, maxLocals=4

Work in progress: `cave_stack_1098.py` (198 lines) written at ~04:31 UTC to compute each
cave's peak stack (CFI/underflow/merge) so maxStack/maxLocals bumps can be finalized. Next on
resume: finish stack analyzer, apply bumps, then MAIN UPDATE 11 items (existing-handlers
artifact + SNI cave_ext + baseline/profile patches).

## MAIN UPDATE 12 — 2026-12-26T07:02Z — Phase 1 accepted; proceed Phase 2 (SNI) then Phase 3

Phase 1 accepted: `patch_image_1098.py`, `validate_m1_1098.py` 56/56 PASS (CFI/stack peaks
keyex3/ske8/cke9/ext2/ccs2, goto_w targets, cave fit, net-zero data tables, registered
fixup/classref sites, maxStack/maxLocals bumps). Great milestone — first end-to-end
validated 1098 artifact.

Proceed directly through Phase 2 and Phase 3 without stopping unless genuinely blocked:

1. **Phase 2 SNI getter/writer:**
   - Locate the hostname getter offline. 342's ext_writer used `aload_0_getfield 20;
     invokevirtual_short slot39` to get the hostname String from the handshake/record object.
     Find the comparable 1098 handshake-object field + method that returns domain name/host
     String (trace from clientHello `aload_0`/handshake constructor fields, or locate readers
     of the domainName field; the stock renegotiation extension fields `0x18/0x19` are not
     the hostname). Record exact field index/slot/token and any fixup registration needed.
   - Find a relocatable writer for the hostname bytes/String in mod0a (scan
     `TLSNoCopyByteArrayOutputStream`/`TLSUtilities` `_lib` static helpers for `write`/`writeString`/
     `writeBytes(byte[])` or a buffer helper with a returned length), or a String->byte[] getter
     plus relocatable byte[] writer. If only writeByte/writeShort exist, an efficient loop over
     the host bytes/chars is acceptable.
   - Emit the `server_name` extension (type `0x0000`, ext len = host+5, list len = host+3,
     name_type 0, name len, host bytes) plus keep renegotiation_info + supported_groups +
     signature_algorithms + ec_point_formats; update total extensions length correctly; return
     `0x1fe4`.
   - Space: `cave_ext` must start at `0x3f71` (clientHello splice target), but the other caves
     can shift right after it: total other caves = 116+48+48+25 = 237 B, so `cave_ext` can grow
     from 148 B up to **228 B** while still fitting 465 B (shift caves, recompute every
     goto_w/read/classref site and entry operand; re-run validator).
2. **Phase 3 baseline/profile pieces (all offline, size-neutral preferred):**
   - `getPriority` TLS/SSL: advertise unsigned C027/C023/003C (342 model: replace method body
     with `enter_narrow; arrayinit int[4] off; areturn` + nop fill using an overwritten existing
     16-byte int[] data slot; identify both TLS10/SSL30 getPriority and whether both paths need it;
     prove no other live consumer breaks).
   - `getConnectionState` TLS/SSL: ensure AES-128-CBC + SHA-256 MAC params for those suites
     (mirror 342 M1 default/arm redirects; if no existing SHA256 MAC arm on 1098, patch the
     selected MAC arm literals/digest using existing data slots).
   - `getPublicKeyAlgorithm`: verify suites map to RSA/ECDSA public-key algorithm arms (not null);
     patch if needed.
   - SHA256 digest/MAC setup: verify/patch digest classref/name mapping so SHA256 MAC works
     (reuse existing data slots; no pool growth/re-sign).
3. Integrate all code+data patches into `patch_image_1098.py` with exact original-byte
   prechecks and extend `validate_m1_1098.py` (full profile checks + NIST/TLS record logic +
   M1 33/33 carry-forward). Update table/report/status/mirrors; mark READY only if the full
   profile validates. Watcher re-armed.

## MAIN UPDATE 13 — 2026-12-26T07:12Z — CRITICAL cave_ext writer bug found; SNI design fix

Main audited the existing cave_ext bytes/tokens and found a **semantic bug in cave_ext that
must be fixed** (validator missed it because it only checked CFI/stack):

- Token `08 0a 40 12 71` = mod0x0a cls0x40 rout0x7112 = **TLSUtilities.writeIntegerTwoBytes
  (DataBuffer,int)** -> emits 2 bytes. (Class 0x40 is TLSUtilities, not TLSNoCopy.)
- Token `08 0a 40 2c 71` = mod0x0a cls0x40 rout0x712c = **TLSUtilities.writeIntegerThreeBytes
  (DataBuffer,int)** -> emits **3 bytes**, NOT a 1-byte writer.
- Current cave_ext calls rout 0x712c three times intending 1-byte values (reneg inner len 0,
  pointfmt list_len 1, pointfmt format 0), so it actually emits 14×2 + 3×3 = **37 bytes**
  while the outer extensions length says 29; reneg_info and ec_point_formats are malformed.
  Fix cave_ext before Phase 2 completion and add a byte-stream simulation check to the
  validator.

**Clean fixes (no new fixup sites needed):**
- 1-byte + next 2-byte field packing with writeIntegerThreeBytes (big-endian 3 bytes):
  * reneg inner `0x00` followed by supported_groups type `0x000a` => `write3(0x00000a)`
    emits `00 00 0a`. Then `write2(0x0004)`, `write2(0x0002)`, `write2(0x0017)`.
  * pointfmt data `01 00` followed by next ext type `0x000a` + len `0x0004`:
    `write2(0x000b)`, `write2(0x0002)`, `write3(0x010000)` (`01 00 00`),
    `write3(0x0a0004)` (`0a 00 04`), `write2(0x0002)`, `write2(0x0017)`.
  * SNI name_type `0x00` + host length (2 bytes) => `write3(hostlen)` emits `00 hi lo`;
    then ext/list lengths as write2; then host bytes.
- Host bytes: use relocatable crypto-10 static `writeByteArray(DataBuffer,byte[])` @0x2998
  (find exact internal static token/class; previously identified as relocatable) with
  `String.getBytes()` if you can encode that call; or loop host chars via `String.charAt`
  and `DataBuffer.write(int)` member52 fixup (one loop site; verify whether dead WTLS
  member52 sites 0xad85/0xaeab are unused on the TLS path in addition to the 2 already used
  by cke — if so repoint one for the loop; otherwise prefer writeByteArray @0x2998).
- You may also omit reneg_info on initial ClientHello (342 ext_writer does), but packing
  preserves it safely if desired.

Validator must simulate the emitted DataBuffer byte stream and parse the extension block:
outer total length == actual remaining bytes; each extension type/length stays in bounds;
SNI list/name-type/hostlen/host bytes match the getter hostname; groups/sigalgs/pointfmt
bytes match expectations. Do not mark Phase 2 done until this passes.

Then continue Phase 3 baseline items as in MAIN UPDATE 12/11. Watcher armed.

## MAIN UPDATE 14 — 2026-12-26T07:20Z — answer: 0x2998 is phantom; use DataBuffer.writeStringBytes slot 30

Your cave_ext fix/61-61 validation accepted. Answers to your 3 questions:

1. **`writeByteArray @0x2998` does NOT exist — retract that plan.** `0x2997` is the use-site
   operand offset of an ordinary DataBuffer virtual call (instruction at 0x2996, member index 64)
   inside `SSLHandshakeProtocol.sinitvinitHelloDone` (0x2988..0x29bc); `0x2998` was a misread
   second `ff` byte, not a method/routine offset. There is no static `writeByteArray` at 0x2998
   and no token/registration to resolve. (Also class 0x40 of net_rim_crypto-9 is `TLSUtilities`,
   not TLSNoCopy.)
2. **Use the real DataBuffer String writer instead:** decompiled `net_rim_cldc` 7.1.0.1098
   `DataBuffer.java` has:
   - `writeStringBytes(DataBuffer, String, int, int)` at **vtable slot 30** (the 2-arg
     `writeStringBytes(DataBuffer, String)` calls `invokevirtual_short .virtual_30 idx=30`
     with `(String, 0, stringlength)`).
   - Call it in cave_ext with the 2-byte short form:
     `aload_1` (DataBuffer local), `aload_3` (host String), `iconst_0`,
     `aload_3`, `0xd9` (stringlength), `0xde 0x7b` (`invokevirtual_short`: slot 30<<2 | (argc-1=3)
     = 0x7b, argc=4).
   - This is a cross-module short call like 342 M1's `de e9` DataBuffer slot58; no member fixup,
     no classref, no data patch. It loops chars and writes one byte per char to the DataBuffer
     (ASCII hostnames; no String.getBytes needed). Stack effect pops 4, pushes 0.
3. **String->bytes:** not needed; use `stringlength` (0xd9) for hostlen and
   `writeStringBytes(slot30)` for host bytes. (Null-host branch: skip the SNI extension as usual.)

**SNI tiling reminder:** outer ext length becomes `38 + hostlen` (base 29 + SNI ext hostlen+9).
Write it with `write2(38+hostlen)` (push hostlen via `aload_3; stringlength`, add bipush 38, or
store in a local). SNI ext: `write2(0x0000)`, `write2(hostlen+5)`, `write2(hostlen+3)`,
`write3(hostlen)` (name_type 0 + name_len), then the `slot30 writeStringBytes` call above.
All existing single-byte packing stays as fixed. Bump clientHello maxStack/maxLocals for locals
(host String, hostlen) and verify with `ext_bytesim` parsing the 5th extension incl. host bytes.
Then continue Phase 3 baseline items. Watcher armed.

## MAIN UPDATE 15 — 2026-12-26T07:24Z — fix audit HIGH: 003C must not route to EC CKE

Main's independent audit (`astra_out_js/CLAUDE_AUDIT_CURRENT_BYTECODE_2026-12-26.md`) passed both
artifacts bit-exact but found a HIGH bug in the 1098 keyex/CKE routing:

- The keyex caves normalize `C027/C023/003C` all to key `0x01` -> Byte(1), and the CKE `key1`
  reroute (`0x6fc8 1800->5400`) sends **every id-1 CKE** into `cave_cke` (EC-only). `0x003C` is
  `TLS_RSA_WITH_AES_128_CBC_SHA256` (RSA key exchange; no SKE, `field7` null), so if a server
  selects 003C the client sends an EC point / dereferences null field7 -> handshake failure.

**Fix (preserve 003C as RSA fallback, no EC handler for it):**
1. Split the keyex normalization in both `cave_keyex_tls`/`cave_keyex_ssl`: keep `C027/C023 -> key
   0x01` (Byte(1)=ECDHE id1); map `003C -> key 0x03` (Byte(2)=RSA id2). Key `0x03` exists in BOTH
   1098 TLS10 and SSL30 maps -> same id2. Verify the cave still fits (currently ~90B free in the
   465B window; two extra cases cost ~26B total) and recompute stack/CF/header bumps.
2. Keep CKE `key1 -> 0x701c` (EC arm -> cave_cke) and leave **`key2 -> 0x6fe0` stock RSA arm**
   untouched (it is the RSA `generatePremasterSecret` path). Confirm SKE `id1 -> cave_ske`, while
   RSA id2 never sends SKE (no SKE arm needed / stock arm untouched).
3. Add validator reachability checks:
   - For each offered suite `{C027,C023,003C}`: keyex cave returns expected id (1,1,2); id1 enters
     EC SKE/CKE paths; id2 enters RSA CKE arm 0x6fe0 and never cave_cke; DH ids 5-9/11 (whose
     dead read sites are repurposed in the data patch) are unreachable from offered suites.
   - Assert the CKE switch still maps key1->0x701c and key2->0x6fe0 after patching.
4. Other audit notes: (a) empty reneg_info is valid for initial ClientHello; if renegotiation is
   in scope, preserve stock field24/25 data path, otherwise document initial-handshake-only.
   (b) validator should simulate reachability for data-donor dead sites (above). (c) low maxStack
   bump on keyex if unnecessary is harmless but keep exact measured peak.

Continue SNI with MAIN UPDATE 14 (`DataBuffer.writeStringBytes` slot30 = `de 7b`) and then Phase 3
baseline items. Watcher armed.

## MAIN UPDATE 16 — 2026-12-26T07:36Z — SNI/003C accepted (70/70); integrate Phase 3 now

Main independently ran `validate_m1_1098.py`: **70/70 PASS**, size-neutral .cod 85504, SNI
server_name + null-host fallback parse, keyex ids 1,1,2 + DH-donor reachability verified.
Accepted.

Claude #4's Phase-3 dossier is available at
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_1098_PHASE3_RE_2026-12-26.md`
(+ `astra_out_js/claude_1098_re4/phase3_patch_records.json`). #4 is currently finalizing exact bytes
for the two data-slot/classref items and Main will relay when ready. Proceed now with what is ready:

1. **Integrate `getConnectionState` cipher default redirect (READY-BYTE-EXACT):**
   `0x5cd3: fc 00 -> bc 00` (TLS `TLSCipherSuiteFactory.getConnectionState` @0x5bf8; routes default
   C027/C023/003C to AES128-CBC arm 0x5d8f; cross-checked equals 342 `0x6e94=bc00`). Add exact
   original-byte precheck, patch_image entry, validator decode/check. Do **not** patch SSL30
   getConnectionState (M1 TLS-only per 342/dossier) and do **not** patch getPublicKeyAlgorithm
   (no-op per dossier/342).
2. **Integrate `getConnectionState` SHA256 MAC arm `@0x5eb4`** once SHA256Digest classref/ldc is
   assigned (13-byte replacement template in dossier:
   `41 24 20 de 59 41 28 <S256lo> <S256hi> de 55 41 1b`). #4 is producing the exact classref/
   string/name-ptr patch bytes; in parallel you can parse the 1098 classref name-pointer table and
   find the same spare classref/reclaimable string slot, but prefer #4's bytes when Main relays.
3. **Implement `getPriority` TLS @0x625c** (`dd 2d 05 10 00 <off> 1b` + nop fill) using a
   size-neutral 16-byte int[] slot containing `{C027,C023,003C,002F}`. Dossier recommends reusing
   the stock priority array slot (trace helpers rout925d/928a/927f) or a proven reclaimable slot;
   #4 is finalizing the exact offset. Add exact precheck/validator and verify offered suites are
   `{C027,C023,003C,002F}` (order per 342 reference; SSL30 getPriority optional/not required for M1).
4. Integrate all into `patch_image_1098.py` (code+data prechecks), extend `validate_m1_1098.py`:
   exact byte-stream decode checks + getConnectionState routing for C027/C023/003C -> AES128-CBC +
   SHA256/len32, 002F -> untouched SHA1 path, getPriority advertised list check, digest classref
   resolves SHA256Digest, no live tree/state breaks. Update patch table/report/status/mirrors.
   Mark READY only when the full profile validates. Watch for Main's relay of #4's final bytes.

## MAIN UPDATE 17 — 2026-12-26T07:43Z — Claude #4 final exact Phase-3 bytes READY: integrate and validate

Claude #4 finalized all remaining Phase-3 patches, size-neutral (codeSize 52996, dataSize 31784,
no fixup-table edits, no re-sign); Main ran `claude_1098_re4/verify_phase3.py` -> 20/20 PASS.
Key correction: 1098 MAC digest is **name-driven** (`de55` stores digest name String; SHA1 arm
`ldc 0x2cc0` -> charoff 0x2a18 "SHA1"); no SHA256Digest classref rename needed. `ldc` operand ->
string charoff = `operand - 0x2a8`; literal header `(u16 len, 24 d8)` at charoff-4.

Exact patches to integrate (apply order item4 -> 2b -> 2a(already) -> 1):

1. **Item 4 (data 0x2f80, dead class-name literal):**
   - precheck `data[0x2f80:0x2f84] == 36 00 24 d8`
   - write 10 bytes `06 00 24 d8 53 48 41 32 35 36` = header len6 + `"SHA256"` (charoff 0x2f84)
   - yields `ldc` operand `0x322c` (`0x2f84 + 0x2a8`).
2. **Item 2b (code 0x5eb4, 13B):**
   - precheck old `67 00 de 54 24 2f 08 0a 40 54 71 41 1b`
   - new `41 24 20 de 59 41 28 2c 32 de 55 41 1b`
   - decode: aload_2; bipush 32; de59(MAClen); aload_2; ldc 0x322c("SHA256"); de55(setDigest name);
     aload_2; areturn. MAC switch default already ->0x5eb4; 0x2f stays SHA1 arm 0x5ea7.
3. **Item 1 (code 0x625c + data 0x2fc0):**
   - precheck code prefix `data code[0x625c:0x6264] == dd 08 02 3c c6 92 55 08`
   - write `dd 2d 05 10 00 c0 2f 1b` then pad `0xcc` to method end 0x629d
     (`enter_narrow; arrayinit int[4] @data 0x2fc0; areturn`)
   - data precheck header @0x2fbc == `33 00 24 d8`
   - write data[0x2fc0:+16] = `27c0000023c000003c0000002f000000` (int[4] {C027,C023,003C,002F}).
4. **Item 3 / SSL30:** no patch (already per dossier). Item 2a already integrated (0x5cd3 fc00->bc00).

Integrate these with exact prechecks into `patch_image_1098.py`, extend `validate_m1_1098.py` with
re4's validator assertions (ldc 0x322c -> len6 tag24d8 "SHA256"; decode 0x5eb4; decode 0x625c;
data int[4]; MAC default/0x2f SHA1 untouched; cipher default 0x5d8f; 44 pairs unchanged;
getPublicKeyAlgorithm bytes unchanged; event byte-stream/SNI/keyex checks). Update table/report/
status/mirrors; if all validate, mark **READY** with only genuine device-only residuals listed
(DigestFactory.getInstance("SHA256") registration, live cert-path null-publicKeyAlgorithm acceptance,
ClientHello sourcing offers from getPriority, runtime scan bases/tokens). Reference report:
`astra_out_js/CLAUDE_1098_PHASE3_RE_2026-12-26.md`; records:
`astra_out_js/claude_1098_re4/phase3_patch_records.json`.

## MAIN UPDATE 18 — 2026-12-26T08:00Z — corrections CONFIRMED; mark profile READY

Main independently verified both of your corrections against `crypto_orig_sibs/net_rim_crypto-10.cod`:
- `.cod` layout is header44 + code52996 + data31784 + trailing signature680 = 85504 (no load-time
  gap). `data` offsets are identity: `cod_data[0x2cc0]="SHA1"`, `[0x2c54]="RSA"`, `[0x2b74]="MD5"`
  match `ldc` operands directly. `net_rim_crypto-10_1098_data.bin` was corrupted by an extraction
  script that mistook the 680B trailing signature for a data gap and deleted 680 bytes at 0xb0c
  (hence the +0x2a8 shift); `data_roundtrip_1098.py` already parses the authoritative `.cod`.
  **arrayinit data offsets are also `.cod-data` identity** (same flat data section; no alternate
  frame exists in COD v6/loaded data). Keep `0x3268`, not 0x2fc0.
- cc-pad to `0x6294` confirmed: next method header at `0x6294..0x629c`, code `0x629d`; padding to
  `0x629d` would clobber it. Your 0x625c..0x6294 stub+cc is correct.
- Main ran `validate_m1_1098.py`: **88/88 PASS**, `.cod` 85504, size-neutral, prechecks all
  satisfied, getConnectionState cipher default 0x5d8f, MAC default -> SHA256 name-driven
  (`ldc 0x322c`), getPriority int[4] @0x3268, getPublicKeyAlgorithm unchanged.

**Finalize as READY:** update patch table/report/status/mirrors/AGENT_SYNC to READY with the final
artifact hash(es), complete code+data patch list, prechecks, validation result 88/88, and clearly
separated device-only residuals: (a) DigestFactory.getInstance("SHA256") registration / real
HMAC-SHA256 MAC acceptance, (b) live cert-path acceptance of null getPublicKeyAlgorithm for EC
suites, (c) ClientHello actually sourcing offers from getPriority, (d) device page bases/scan
tokens and downstream re-sign of the stale 680B signature. Also ensure exact final `.cod` output
is saved/mirrored and list its sha256. No more offline RE is expected; task completes at READY.

## MAIN UPDATE 19 — 2026-12-26T08:05Z — M1 1098 READY accepted; offline night loop COMPLETE

Main verified the final `crypto-10_1098_M1_patched.cod`:
sha256 `be26487a26b0c5b91d772a1273c45d8d28cf8047ae1f7d2a59fd81548b27070e`, 85504 B,
`validate_m1_1098.py` 88/88 PASS, size-neutral (code 52996 / data 31784 unchanged).
READY report + `tls1098_m1_patch_table_v13_FINAL.json` accepted.

All offline workstreams are now complete:
- 1098 M1 profile READY (this task).
- 342 M2 GCM V7 offline complete.
- Independent audit complete; re4 Phase-3 dossier complete.

No further offline work requested. Night watcher loop is COMPLETE; Main moves to device
staging/re-sign/testing (1098 signature re-sign + device-only residuals listed in READY report,
342 M2 Stage A/B). If device traces expose an offline bug, Main will reopen this session with a
new MAIN UPDATE. Stop here; do not arm further watchers.

## MAIN UPDATE 20 — 2026-12-26T15:00Z — 1098 re-sign conclusively infeasible; use RAM staging only; STOP

Main reviewed `astra_out_js/claude_1098/SIGNING_PATH_2026-12-26.md`. Findings accepted:
- The trailing 680 bytes are 5 x 136-byte RIM RSA-1024/SHA-1 PKCS#1 v1.5 signature records
  (keyIds `0x33`/`RCR`/`RBB`/`RCI`/`RRT` at file offsets 84824/84960/85096/85232/85368);
  on-device verifier is strict (hard-coded RIM public keys, full DigestInfo/offset/hash match).
- RIM's signing servers/private keys are unavailable; `forge_cod_sig.py` random signatures are
  cryptographically rejected on-device (`0x6f`); `crypto_signed_patched/net_rim_crypto-10.cod`
  is a prior data-only patch with unchanged stock signature (not a re-sign precedent).
- Therefore offline re-sign of `crypto-10_1098_M1_patched.cod` is impossible. Treat that `.cod`
  as the verified patch source/byte-delta + v13 table, not as an installable signed module.
- The only viable 1098 device path is the same 342-style RAM staging of the stock RIM-signed
  `crypto-10` module, gated on (a) a 1098 device + `/reentry`-class exploit foothold, and
  (b) deriving 1098 stock `crypto-10` page-scan markers/RAM-offset mapping. Main/RE4 owns the
  staging plan; do not do more offline re-sign work.

1098 M1 offline task is COMPLETE. Stop here; do not arm further watchers or pursue re-sign.
