# Atomic Next-Stage Plan — Interface Audit

Ranked sequence of device stages for post-USB-disconnect testing on the
BB 9900 (stock chevka 7.1.0.342 / OSBL 5.1.0.276). Each stage is one
mutation with explicit readback, restore, and branch selection.

**Prerequisites:** Browser exploit loaded via OTA, KGSL kernel R/W active,
kernel code execution confirmed, `/store` alias working (USB disconnected),
live NVS read/write confirmed.

---

## Stage N1 — Persistence Marker (Baseline)

**Goal:** Confirm `/store/tmp/` survives reboot with USB disconnected.

**Mutation:** Write a 16-byte marker file to `/store/tmp/claude_test.bin`
via FAT write through the VFS alias.

**Beacon sequence:**
```
N1_WRITE  path=/store/tmp/claude_test.bin  size=16  crc=<computed>
N1_VERIFY read=/store/tmp/claude_test.bin  size=16  crc=<match?>
```

**Readback:** Open and read the file back; verify CRC match.

**Restore:** Delete the marker file (FAT unlink or overwrite with zeros).

**Branch:**
- CRC match → `/store` persistence confirmed → proceed to N2
- Read fails → VFS alias broken or FAT write failed → debug alias first

---

## Stage N2 — NVS Tag 0x32 Write (Code-Signing Policy)

**Goal:** Write the code-signing policy flag from 1 to 0 and test whether
unsigned modules gain auto-start privileges.

**Mutation:** NVS write to tag 0x32, changing value from `01 00 00 00` to
`00 00 00 00`. Use the confirmed NVS write primitive.

**Beacon sequence:**
```
N2_READ   tag=0x32  offset=0x354  current=[47cc11bc,00000001]
N2_WRITE  tag=0x32  offset=0x358  old=00000001  new=00000000
N2_VERIFY tag=0x32  offset=0x354  readback=[47cc11bc,????????]
```

**Readback:** Re-read the NVFF record and verify tag 0x32 value is now 0.

**Restore:** Write the value back to `01 00 00 00`. Do NOT reboot until
readback confirms the write succeeded and restore is tested.

**Branch:**
- Write+readback confirms 0 → proceed to N3 (reboot test)
- Write fails or readback shows no change → NVS write path may need NVFF
  CRC update → try writing CRC field at offset 0x08 as well, or use the
  NVS delete+recreate path
- Readback shows corruption → restore original bytes, abort

---

## Stage N3 — Reboot with Tag 0x32 = 0

**Goal:** Reboot and observe whether the signing policy change persists
and affects module loading.

**Pre-reboot checklist:**
1. Confirm N2 write persists in NVS readback
2. Ensure BootProbe (module 158, uid=0x6B2A91ED) is still installed
3. Record current event-log position

**Mutation:** Reboot the device (via watchdog, power cycle, or controlled
reset).

**Beacon sequence (after reboot, re-establish exploit):**
```
N3_BOOT    re-exploit via OTA
N3_NVS     tag=0x32  readback=[47cc11bc,????????]  persisted?
N3_EVLOG   search for "missing RRT" / "no sig from" / "BootProbe"
```

**Readback:**
1. Re-establish browser exploit and kernel R/W
2. Read NVS tag 0x32 — did the value persist across reboot?
3. Read event log via kernel memory — search for BootProbe:
   - `CMM: BootProbe(158) no sig from 0x545252` → still denied (NVS
     flag ignored, hardware fuse authoritative)
   - No "missing RRT" for BootProbe → **bypass succeeded**
   - `AppManager: module BootProbe missing RRT signature` → denied,
     NVS flag not effective

**Restore:** Write tag 0x32 back to 1 if bypass did not work (preserve
device state).

**Branch:**
- BootProbe runs at boot (no "missing RRT") → **signing bypass achieved**
  → proceed to N6 (persistent root)
- "missing RRT" still appears → hardware fuse overrides NVS → proceed to
  N4 (native CMM patch)
- NVS tag 0x32 reverted to 1 after reboot → firmware resets NVS on boot
  → try writing after CMM runs (timing-dependent) or proceed to N4

---

## Stage N4 — CMM Signature-Presence Patch (RAM)

**Goal:** Patch the CMM signature-recording function in RAM so that all
modules appear to have all required signatures, including RRT (0x545252).

**Target:** The function that logs `no sig from 0x%x` at VA `0x401AD9FC`.
This function sets a per-module "signature absent" flag for each missing
key. Patching the branch that sets this flag to always set "signature
present" would cause AppManager to see all keys as present.

**Mutation:** Locate the branch instruction in the CMM verification path
(near `0x401ADA18` — the ARM code immediately after the format string)
and NOP or invert the conditional. Use kernel code execution to write the
patch.

**Beacon sequence:**
```
N4_READ   va=0x401ADA18  words=8  (disassembly of CMM sig-absent path)
N4_PATCH  va=<branch_addr>  old=<cond_branch>  new=<NOP or invert>
N4_VERIFY va=<branch_addr>  readback=<patched_instruction>
```

**Readback:** Re-read the patched instruction to confirm the write.

**Restore:** Write the original instruction bytes back.

**Branch:**
- Patch applied successfully → proceed to N5 (test with BootProbe)
- Code region is read-only (MMU protection) → need to remap page as
  writable via kernel page-table edit → additional sub-stage
- Instruction not where expected → disassemble surrounding region to
  locate exact branch

---

## Stage N5 — BootProbe Auto-Start Test (Post-Patch)

**Goal:** With the CMM patch active, trigger a module re-scan or install a
fresh module and verify auto-start succeeds.

**Mutation:** Install a fresh unsigned test module (BootProbe3) via OTA or
direct FAT write to `/store/applications/`, then trigger JVM module
reconciliation.

**Beacon sequence:**
```
N5_INSTALL  module=BootProbe3  method=OTA|FAT
N5_EVLOG    search for "BootProbe3" in event log
N5_AUTORUN  check for BootProbe3 HTTP beacon at boot
```

**Readback:** After the next reboot:
1. Re-establish exploit
2. Check event log for BootProbe3 — look for absence of "missing RRT"
3. Check whether BootProbe3's boot-time HTTP request was received

**Restore:** Erase BootProbe3 via JavaLoader or FAT delete.

**Branch:**
- BootProbe3 auto-starts → **CMM patch bypasses RRT gate** → proceed to N6
- BootProbe3 still denied → AppManager checks independently of CMM →
  need to patch AppManager directly → locate `missing RRT signature`
  string reference in AppManager code, patch the comparison or branch
- Module not discovered → FAT write alone insufficient, need module store
  index update

---

## Stage N6 — Persistent Root Mechanism

**Goal:** Establish a reboot-persistent code execution path that
survives power cycles without manual re-exploitation.

**Strategy depends on which path succeeded:**

### Path A: NVS tag 0x32 bypass (from N3)

If writing tag 0x32 to 0 grants auto-start to unsigned modules:
1. Build BootProbe3 with auto-start flag and controlled API access
2. Install via JavaLoader (or OTA/FAT)
3. BootProbe3 runs at boot, makes HTTP request to OTA server
4. OTA server delivers new shellcode stages as needed
5. **Persistent:** NVS tag 0x32 stays at 0 across reboots

### Path B: RAM patch via kernel code execution (from N5)

If the CMM/AppManager patch must be applied each boot:
1. BootProbe3 cannot auto-start (the patch isn't applied yet)
2. Need an earlier execution point — before AppManager runs
3. Options:
   a. **Kernel module/hook:** Write a persistent ARM stub to `/store` and
      hook a boot-time kernel function (e.g., VFS init or FAT mount) to
      apply the CMM patch. Requires locating a hookable function pointer
      in a writable kernel data structure.
   b. **Browser re-entry:** Set browser homepage to the OTA exploit page.
      After reboot, user opens browser → exploit re-runs → kernel R/W
      re-established → CMM patch applied → modules re-scanned. Not fully
      automatic (requires browser launch).
   c. **Atom DB injection:** If the atom database (`/store/system/atom.dat`)
      is writable and its format can be reverse-engineered, inject an entry
      that causes a system component to load a patched configuration.

### Path C: Direct module store manipulation (if N4/N5 insufficient)

1. Read the contents of `/store/applications/` to understand the module
   store format
2. Craft a module entry with fabricated signature metadata in the store
   index (not the .cod file — the store's internal bookkeeping)
3. If the store index records signature presence separately from the .cod
   trailer, inject a "has 0x545252" flag without valid crypto

---

## Stage Summary Table

| Stage | Mutation | Readback | Restore | Next if success | Next if fail |
|-------|----------|----------|---------|-----------------|--------------|
| N1 | Write marker to /store/tmp/ | Read + CRC verify | Delete file | N2 | Debug alias |
| N2 | NVS tag 0x32: 1→0 | NVS re-read | Write back to 1 | N3 | CRC update or N4 |
| N3 | Reboot with tag 0x32=0 | Event log + NVS | Write back to 1 | N6 (Path A) | N4 |
| N4 | CMM RAM patch | Instruction readback | Write original back | N5 | Disassemble more |
| N5 | Install BootProbe3 + test | Event log + HTTP | Erase module | N6 (Path B) | Patch AppManager |
| N6 | Persistent root setup | Boot-time beacon | Reverse all changes | Done | Alt strategy |

---

## Risk Assessment

| Stage | Reversibility | Brick risk | Notes |
|-------|---------------|------------|-------|
| N1 | Full (delete file) | None | FAT is robust |
| N2 | Full (write back) | Very low | NVS is designed for writes |
| N3 | Full (write back after re-exploit) | Low | If NVS corruption prevents boot, power + hold for factory reset |
| N4 | Full (write original back) | Very low | RAM-only, lost on reboot |
| N5 | Full (erase module) | Very low | Standard module management |
| N6 | Depends on path | Low-Medium | Path A: NVS write-back; Path B: RAM-only; Path C: store index restore |

---

## Priority Rationale

**N1 (marker)** is the safety baseline — confirms the write path works
before touching security-critical data.

**N2/N3 (tag 0x32)** is the highest-value target. If the NVS flag
controls signing policy, writing one u32 from 1 to 0 achieves full
persistent signing bypass with minimal risk. This is the "big bet" —
all evidence says the hardware fuse overrides it, but the flag IS present
in the live NVS with value 1, which means *something* reads it.

**N4/N5 (CMM patch)** is the fallback for when N3 confirms the hardware
fuse is authoritative. This is a RAM-only approach that must be re-applied
each boot, making it a stepping stone to N6 rather than a final solution.

**N6 (persistent root)** is the end goal — reboot-persistent execution
without manual intervention. The path depends on what N2/N3/N4/N5 reveal.
