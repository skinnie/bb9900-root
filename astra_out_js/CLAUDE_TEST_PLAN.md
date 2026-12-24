# Prioritized Atomic Device-Test Plan

Ranked sequence of small, single-mutation stages for the BB 9900 (stock
7.1.0.342). Each stage has one probe or mutation, an exact readback check,
a rollback action, and a decision branch.

**Prerequisites for all stages:**
- Full exploit chain: JSArray sort UAF -> addrof/leak -> fake sparse-map
  R/W -> vtable dispatch -> reprotectRegion RX -> ARM shellcode.
- KGSL arbitrary kernel R/W (driver_enter -> device_start -> sharedmem_alloc
  -> forged memdesc with word2=0xffffffff).
- Kernel-mode code execution via /dev/null read-slot redirection.
- Safe mount alias: media/mmc -> tmp/mmc12 (same-length rename).

---

## Phase 1: Repair and Verify (run first, every session)

### Stage R1 — Unconditional VFS record repair

**Mutation:** Write correct values to both mount-path cache nodes.

**Actions:**
1. KGSL sharedmem_write to 0x605004b8: `media/mmc\0` (12 bytes)
2. KGSL sharedmem_write to 0x60500478: `0x0af43183` (hash)
3. KGSL sharedmem_write to 0x605005f8: `sys/media/mmc\0` (16 bytes)
4. KGSL sharedmem_write to 0x605005b8: `0x01f641f3` (hash)
5. KGSL sharedmem_write to 0x605005bc: `0x0000000d` (length)

**Readback check:**
```
R1_MN=00000000 media/mmc@605004b8=6964656d,6d6d2f61,00000063
R1_MH=00000000 hash@60500478=0af43183
R1_SN=00000000 sys/media/mmc@605005f8=2f737973,6964656d,6d6d2f61,00000063
R1_SH=00000000 hash@605005b8=01f641f3
R1_SL=00000000 len@605005bc=0000000d
```

**Rollback:** None needed (this IS the repair).

**Branch:**
- All readbacks match -> proceed to R2
- Any write returns nonzero -> STOP, report KGSL failure, do not proceed

### Stage R2 — Baseline open verification

**Mutation:** None. Open known-working paths.

**Actions:**
1. open("/sys/media/mmc", O_RDONLY|O_DIRECTORY, 0x100) -> fd_sys
2. close(fd_sys)
3. open("/tmp", O_RDONLY|O_DIRECTORY, 0x100) -> fd_tmp
4. close(fd_tmp)

**Readback check:**
```
R2_SYS fd=0x16+ close=00000000
R2_TMP fd=0x17+ close=00000000
```
(fd values are session-dependent but must be positive)

**Rollback:** Close any open fds.

**Branch:**
- Both fds positive -> proceed to Phase 2
- fd_sys = -1 -> VFS is broken; reboot and retry
- fd_tmp = -1 -> /tmp not mounted; unexpected, investigate

---

## Phase 2: Safe Alias Verification

### Stage A1 — Alias open and close (no content access)

**Mutation:** Temporarily rename media/mmc -> tmp/mmc12.

**Actions:**
1. Write "tmp/mmc12" to 0x605004b8 (12 bytes)
2. Write hash 0x03644d02 to 0x60500478
3. Readback both to confirm patch
4. open("/tmp/mmc12", O_RDONLY|O_DIRECTORY, 0x100) -> fd_alias
5. Immediately restore "media/mmc" and hash 0x0af43183
6. Readback restored hash
7. close(fd_alias) if positive

**Readback check:**
```
A1_PATCH name=2f706d74,31636d6d,00000032 hash=03644d02
A1_ALIAS fd=0x17+ (positive = success)
A1_RESTORE hash=0af43183
A1_CLOSE=00000000
```

**Rollback:** Step 5 is unconditional (restore runs even if open failed).

**Branch:**
- fd_alias positive -> proceed to A2
- fd_alias = -1 -> Alias resolution failed post-reboot; investigate list
  order at +0x08/+0x0c; try alternative alias names; go to Phase 4

### Stage A2 — Alias readdir (read /store root)

**Mutation:** Same as A1 but with readdir before close.

**Actions:**
1. Alias open as in A1
2. Restore media/mmc immediately
3. readdir(fd_alias) in a loop, max 32 entries
4. close(fd_alias)

**Readback check:**
```
A2_DIR n=20+ entries=[applications,dev,system,appdata,tmp,home,...]
```

**Rollback:** Close fd, restore done in step 2.

**Branch:**
- Entry count > 0 and contains "applications" -> proceed to Phase 3
- Entry count = 0 -> fd was valid but readdir failed; investigate

---

## Phase 3: Persistence Test

### Stage P1 — Write marker file to /store/tmp/

**Mutation:** Create a file on mmc1.

**Actions:**
1. Alias open /tmp/mmc12/tmp/testfile.txt with O_WRONLY|O_CREAT (0x82)
2. Write 16 bytes: "persist_test_v1\n"
3. Close
4. Restore alias
5. Re-open /tmp/mmc12/tmp/testfile.txt with O_RDONLY
6. Read 64 bytes
7. Close
8. Restore alias

**Readback check:**
```
P1_WRITE fd=0x17+ write_ret=00000010
P1_READ fd=0x18+ data=70657273,6973745f,74657374,5f76310a
```

**Rollback:** If write succeeded, file can be deleted later via DFTP.

**Branch:**
- Write returns 16 and read returns matching bytes -> REBOOT, then run P2
- Write returns -1 -> O_CREAT via alias not supported; try write to
  existing file (use /store/tmp/medialoader.ml which is known to exist
  and be 0 bytes)
- Read returns different data -> Partial write; investigate FAT state

### Stage P2 — Post-reboot readback

**Mutation:** None. Read the file written in P1 after a fresh boot.

**Actions:**
1. Run full exploit chain from scratch
2. Run R1 (repair) and R2 (baseline verify)
3. Alias open /tmp/mmc12/tmp/testfile.txt with O_RDONLY
4. Read 64 bytes
5. Close and restore

**Readback check:**
```
P2_READ fd=0x17+ data=70657273,6973745f,74657374,5f76310a
```

**Rollback:** Delete via DFTP: `dftp.py DELETE /store/tmp/testfile.txt`

**Branch:**
- Data matches "persist_test_v1\n" -> **PERSISTENCE CONFIRMED**;
  proceed to Phase 5
- fd = -1 -> Alias broken post-reboot (known issue); skip to Phase 4
- Data is zeros or different -> Write was cached, not flushed; try P3
  (fsync test) or P4 (/system write test)

### Stage P3 — Write with explicit FAT flush

**Mutation:** Write + invoke FAT flush/sync via kernel code execution.

**Actions:**
1. Same write as P1
2. After close, patch /dev/null read slot to a kernel stub that calls
   the FAT sync function (needs RE of FAT ops table at 0x4be2c144)
3. Trigger read(fd_null) to invoke flush
4. Restore /dev/null read slot
5. Reboot, then run P2 readback

This stage requires further RE of the FAT ops table methods. Only
attempt after P1 fails due to cache-not-flushed.

### Stage P4 — Write to /system via mmc2

**Mutation:** Write to /system instead of /store.

**Actions:**
1. open("/sys/media/mmc/tmp/testfile.txt", O_WRONLY|O_CREAT)
   (Note: /sys/media/mmc is directly openable without aliasing)
2. Write 16 bytes
3. Close
4. Reboot, re-open, read back

This is a fallback if /store writes don't persist. /system (mmc2) may
use different caching.

---

## Phase 4: Post-Reboot Alias Fix Investigation

(Only if alias open returns -1 after reboot)

### Stage F1 — Dump list links after reboot

**Mutation:** None.

**Actions:**
1. KGSL read 16 words starting from media/mmc node at 0x60500464
2. KGSL read 16 words starting from sys/media/mmc node at 0x605005a4
3. KGSL read 4 words from list root at 0x4be37558

**Readback check:** Report all words for offline analysis of link order.

**Branch:**
- Compare link order with pre-reboot state
- If +0x04 (refcount) is 0, try incrementing it to 1 before alias open
- If list order changed, try alias with different prefix (/var/mmc12,
  /etc/mmc12, /dev/mmc12)

### Stage F2 — Refcount manipulation

**Mutation:** Set media/mmc node +0x04 to 1 before alias.

**Actions:**
1. KGSL write 0x00000001 to 0x60500468 (+0x04)
2. Run normal alias sequence
3. Restore +0x04 to original value after open

**Branch:**
- fd positive -> Refcount was the issue; proceed with persistence test
- fd still -1 -> Refcount not relevant; try F3

### Stage F3 — Alternative alias prefix

**Mutation:** Try alias with a different path prefix that is known mounted.

Candidates:
- `/var/mmc12` (9 bytes, same length)
- `/etc/mmc12` (9 bytes, same length)

**Actions:** Same as A1 but with different name string and hash.

Hashes:
- `elf_hash("var/mmc12")` = compute at runtime
- `elf_hash("etc/mmc12")` = compute at runtime

**Branch:**
- One of them works -> Use that alias for persistence tests
- None work -> Path lookup algorithm needs deeper RE

---

## Phase 5: Persistent Root Mechanism

(Only after P2 confirms file persistence)

### Stage X1 — COD file write to /store/applications/

**Mutation:** Write a custom .cod file to the application store.

**Actions:**
1. Via alias, open /tmp/mmc12/applications/testmod.cod with O_WRONLY|O_CREAT
2. Write a minimal COD (unsigned, pre-prepared bytes)
3. Close and restore
4. Reboot
5. Check if the JVM picks up the new module

This is exploratory. The JVM's module-loading behavior with files
placed directly into /store/applications/ is unknown.

### Stage X2 — Persistent autostart via /store/appdata/

**Mutation:** Write a startup-trigger file to /store/appdata/rim/.

This requires further RE of the JVM application-discovery mechanism
and the boot-time module scan paths.

---

## Decision Tree Summary

```
R1 (repair) -> R2 (baseline)
  -> A1 (alias open)
       fd>0 -> A2 (readdir)
                -> P1 (write)
                     write OK -> REBOOT -> P2 (readback)
                                             match -> PERSISTENCE DONE -> X1
                                             zeros -> P3 (flush) or P4 (/system)
                     write -1 -> try existing file
       fd=-1 -> F1 (dump links) -> F2 (refcount) -> F3 (alt prefix)
```
