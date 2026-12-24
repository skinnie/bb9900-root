# Round 3 — Concrete Test Plan

Ranked device and offline tests for the BB 9900 (stock chevka 7.1.0.342 /
OSBL 5.1.0.276). Each test has a specific target, expected readback,
rollback steps, and go/no-go criteria.

---

## Test 1 — Dump and Parse Browser Options Record (DB 0x18)

**Priority:** Highest — prerequisite for browser re-entry path  
**Type:** USB Desktop read (no device modification)

**Target:** Database 0x18 (Browser Options), record index 0

**Procedure:**
1. Connect USB, run `bb9900_root.py desktop --db 0x18`
2. Save the raw record bytes to `recon/db18_browser_options.bin`
3. Parse the serialized Java object to locate the DefaultURL field:
   - Search for UTF-16BE encoded URL string (e.g., current homepage)
   - Map field boundaries, length prefixes, and any checksum fields

**Expected readback:** A single serialized record containing browser
configuration fields including DefaultURL as a UTF-16BE string with
length prefix.

**Rollback:** Read-only — no device state change.

**Go/no-go:**
- Record retrieved and DefaultURL located → proceed to Test 2
- Record empty or unparseable → try DB 0x6e (Service Book) as fallback
- Desktop channel unavailable → cannot proceed with DB-based approach

---

## Test 2 — Desktop Protocol Write Command Discovery

**Priority:** High — enables DB modification  
**Type:** USB Desktop protocol analysis (no device modification)

**Target:** The LoadCommandTable response from Desktop init

**Procedure:**
1. Modify `bb9900_root.py` to log the full LoadCommandTable response
   during `desktop_init()` (the command table packet at step 4)
2. Parse the command table to identify write-related commands:
   - Look for entries containing "Set", "Put", "Add", "Delete", "Write"
   - Record the command byte for each
3. Document the write command's expected parameter format

**Expected readback:** A command table with ~10-20 entries mapping
command names to byte codes. Write commands should parallel the existing
read commands (0x46=GetRecord → 0x47 or similar for SetRecord).

**Rollback:** Read-only — no device state change.

**Go/no-go:**
- Write command found → proceed to Test 3
- No write command in table → Desktop write may not be supported on this
  firmware; consider alternative approaches
- Table unreadable → enhance logging and retry

---

## Test 3 — Browser Options Write Test

**Priority:** High — validates the re-entry mechanism  
**Type:** USB Desktop write (reversible device modification)

**Target:** DB 0x18, record 0, DefaultURL field

**Procedure:**
1. Backup: save original record from Test 1
2. Construct modified record with DefaultURL set to a local test URL
   (e.g., `file:///store/tmp/test.html` or the OTA server address)
3. Write via the Desktop write command discovered in Test 2
4. Read back the record to verify the write succeeded
5. Launch browser on device and observe whether the new URL loads
6. Restore: write back the original record from backup

**Expected readback:** Modified record with new URL in DefaultURL field.
Browser should load the new URL when opened.

**Rollback:** Write back the saved original record bytes.

**Go/no-go:**
- Write succeeded + browser loads new URL → browser re-entry path
  confirmed; document the exact write sequence
- Write succeeded but browser ignores change → record format may include
  integrity check; investigate checksum fields
- Write rejected (error response) → command format incorrect; adjust
  parameters and retry
- Browser loads URL but file:// scheme rejected → use http:// URL instead

---

## Test 4 — CMM Verification Runtime Read

**Priority:** Medium — reveals module metadata layout for future work  
**Type:** On-device kernel memory read (no modification)

**Target:** Per-module signature status table in RAM

**Procedure:**
1. After establishing kernel R/W via browser, read the in-memory module
   table starting from the CMM context structures
2. For BootProbe (module 158, uid 0x6B2A91ED):
   - Read the module descriptor struct
   - Locate the signature status byte at offset +0x00 (expected: 0x32
     for "verify failed" or 0x31 for "no context")
   - Read the verified-key list (populated by function at 0x404852A4)
3. For a known signed module (e.g., net_rim_app_manager):
   - Read the same fields for comparison
   - Document the difference in signature status and key list

**Expected readback:** Module descriptors showing:
- Unsigned module: status 0x31 or 0x32, empty key list
- Signed module: status indicating success, key list with verified IDs

**Rollback:** Read-only — no device state change.

**Go/no-go:**
- Module descriptor layout confirmed → document format for future
  reference; determines whether metadata injection is theoretically
  possible
- Module table not at expected location → scan from known CMM function
  pointers to locate the table base address
- Descriptors match expected format → confirms the boot-time
  recomputation model (no persistent shortcut)

---

## Test 5 — Desktop Command Table Full Dump

**Priority:** Lower — discovery/documentation  
**Type:** USB Desktop protocol analysis (no device modification)

**Target:** Complete Desktop protocol command set

**Procedure:**
1. Enhanced `desktop_init()` to log all command table entries (not just
   database-related ones)
2. Document every command name and byte code
3. Identify any commands related to:
   - Service book management
   - Application installation/removal
   - Configuration provisioning
   - System settings

**Expected readback:** Complete list of Desktop protocol commands with
names and byte codes.

**Rollback:** Read-only — no device state change.

**Go/no-go:**
- Command list documented → enables future protocol research
- Unexpected commands found → investigate for alternative data paths

---

## Priority Summary

| Test | Type | Risk | Value | Dependencies |
|------|------|------|-------|--------------|
| 1 | Read | None | High (prerequisite) | USB connection |
| 2 | Read | None | High (enables writes) | Test 1 |
| 3 | Write | Low (reversible) | High (re-entry path) | Tests 1+2 |
| 4 | Read | None | Medium (documentation) | Kernel R/W active |
| 5 | Read | None | Lower (discovery) | USB connection |

Tests 1-3 form a sequential chain focused on the browser re-entry path.
Test 4 is independent and can run in parallel. Test 5 is opportunistic
documentation.
