# KGSL / filemap / channel Native Interface Audit

Date: 2026-12-21
Firmware: `chevka_extract/chevka_payload.bin` (BB 9900 OS 7.1.0.342, apps-core)
Modules: mod0 (NFC), mod1/OWK (WebKit), mod2 (JSC), mod3 (EGL/KGSL/Bridge)
Prior report: `NATIVE_VFS_NVS_REVIEW.md`
Scope: Read-only offline static analysis — no device access, no weaponization.

---

## 0. Architecture recap

| Item | Value |
|---|---|
| Kernel | OKL4 (Open Kernel Labs, Dec 2011) + Iguana server |
| RTOS layer | Nessus v3 (RIM), FCSE, per-task syscalls |
| SoC | Qualcomm MSM7x30, dual Scorpion, Adreno 205 GPU |
| Compiler | RVCT 4.0 patch 771 (`arm_armrvct40p771`) |
| MMU | FCSE, `MMU_BASE_PID=40` slots, `KERNEL_USES_FCSE=1` |
| Syscall | ARM `SVC #0`, number in `ip` (r12); per-task tables |

### Module ELF layout

All four user-mode ELFs have a single `PT_LOAD` at file offset 0x34:

| Module | VA base | File base | Purpose |
|---|---|---|---|
| mod0 | 0x2000 | 0x34 | NFC (578 KB) |
| mod1 (OWK) | 0x2000 | 0x34 | WebKit (5.1 MB) |
| mod2 (JSC) | 0x630000 | 0x34 | JavaScript Core (7.7 MB) |
| mod3 | 0x2000 | 0x34 | EGL / KGSL / Bridge (3.5 MB) |

VA mapping: `VA = va_base + (file_offset − 0x34)`.

### Syscall cross-check

The prior report's OWK trampoline VAs were incorrect. Verified trampolines
found by scanning for the ARM pattern `E3A0C0xx EF000000 E12FFF1E`
(`mov ip, #N; svc #0; bx lr`):

**Total trampoline counts**: OWK 69 (from VA 0x25e928), mod3 58 (from
0x1941e0), mod0 50 (from 0x067310).

NESSUS_PER_TASK_SYSCALLS confirmed: mod0 (NFC) uses different syscall
numbers from OWK/mod3 for the same operations (e.g. mod0 close=0x4A vs
OWK/mod3 close=0x5A). The device-test numbers match OWK/mod3's table.

Commonly referenced syscalls (full 71-entry table in Appendix C):

| Syscall | OWK VA | mod3 VA | mod0 VA | Device-tested |
|---|---|---|---|---|
| open (0x5f) | 0x25e990 | 0x194274 | 0x067424 | 0x5f ✓ |
| close (0x5a) | 0x25e980 | 0x194258 | 0x067414 | 0x5a ✓ |
| read (0x48) | 0x25e99c | 0x1942b0 | 0x067448 | 0x48 ✓ |
| write (0x4b) | 0x25eabc | 0x1942cc | 0x067464 | 0x4b ✓ |
| ioctl (0x45) | 0x25ee30 | 0x194588 | 0x067540 | — |
| mmap (0x77) | 0x25ec34 | 0x1944d0 | — | 0x77 ✓ |
| mprotect (0x3d) | 0x25e970 | — | — | 0x3d ✓ |
| stat (0x60) | 0x25ea98 | 0x194280 | 0x06754c | 0x60 ✓ |
| lseek (0x47) | 0x25eab0 | 0x194298 | 0x067558 | 0x47 ✓ |
| mkfifo (0x46) | — | 0x19428c | 0x067430 | — |
| fcntl (0x4a) | — | 0x1942c0 | 0x067458 | — |
| yield (0x1c) | 0x25e928 | 0x1941e0 | 0x06732c | — |

---

## 1. KGSL `/dev/graphics/driver`

### 1.1 Device table entry

Payload offset 0x310b3e8:

| Field | Value | Notes |
|---|---|---|
| type_id | 0x0A (10) | |
| flags | 0x01 | Normal access (not privileged: cf. /dev/system=0x08) |
| block_size | 0x4000 | |
| ptr_A | VA 0x4AE3B046 | Kernel init (file 0x0003B046) |
| path | `/dev/graphics/driver` | At payload 0x310b3f8 |
| handler1 | VA 0x4BE2BF4C | File 0x0102BF4C, type 0x21 |
| handler2 | VA 0x4BE2BF58 | File 0x0102BF58, type 0x20 |

Handler types 0x21/0x20 appear on every device in the table (always in that
pair order). They are likely generic VFS read/write entry stubs.

### 1.2 User-space references

| Module | File offsets of string | Context |
|---|---|---|
| mod3 | 0x87ac0, 0x87af1, 0x87b47 | kdMmapRim / kdMunmapRim (OpenKODE layer) |
| mod3 | 0x1162e8 | ioctl_driver_open (KGSL wrapper library) |
| OWK | 0xcfdac, 0xcfddd, 0xcfe33 | Same KGSL wrappers (duplicate code in OWK) |
| OWK | 0x1a4e28 | Additional KGSL open site |

### 1.3 KGSL ioctl architecture

**mod3 path:** A single ioctl dispatch function at VA 0x13f368 wraps the
ioctl trampoline at VA 0x194588. There is exactly one `BLX` to the ioctl
trampoline in all of mod3, at VA 0x13f384.

**OWK path:** All KGSL wrappers in OWK call `CUserIoctl` at OWK VA
`0x203b50` rather than the raw ioctl trampoline. CUserIoctl is a thin
arg-rearrangement shim (verified disassembly):

```
0x203b50: push  {r0, r1, r2, r3}
0x203b52: str   lr, [sp, #-4]!
0x203b56: sub   sp, #0xc
          ; rearrange stack-passed args into registers (r0=fd, r1→r2=cmd)
0x203b6c: blx   0x25ee30         ; ioctl trampoline (mov ip, #0x45; svc #0; bx lr)
0x203b70: add   sp, #0xc
0x203b72: ldr   pc, [sp], #0x14
```

Calling convention: `CUserIoctl(fd, cmd, arg_buf, arg_size)`.
The command number is a small integer (1–45), **not** a Linux `_IOWR`
encoded value.

### 1.4 KGSL ioctl request table

42 call sites found to the dispatch function. Request numbers are **simple
sequential integers** (1–45), not Linux `_IOC(dir, type, nr, size)`:

| # | Name | Description | mod3 call VA |
|---|---|---|---|
| 1 | kgsl_driver_enter | Open GPU session (returns handle) | 0x117f1c |
| 2 | kgsl_driver_exit | Close GPU session | 0x117f78 |
| 3 | kgsl_device_start | Start GPU device | 0x117fce |
| 4 | kgsl_device_stop | Stop GPU device | 0x118020 |
| 5 | kgsl_device_idle | Wait for GPU idle | 0x118076 |
| 6 | kgsl_device_getproperty | Read device property (size-checked) | 0x1180fa |
| 7 | kgsl_device_setproperty | Set device property (size-checked) | 0x118192 |
| 8 | kgsl_device_regread | Read GPU register | 0x1181f8 |
| 9 | kgsl_device_regwrite | Write GPU register | 0x11825c |
| 10 | kgsl_device_waitirq | Wait for GPU interrupt | 0x1185a6 |
| 11 | kgsl_cmdstream_issueibcmds | Submit GPU command buffer (numibs checked) | 0x118642 |
| 12 | kgsl_cmdstream_readtimestamp | Read command completion timestamp | 0x1186a8 |
| 13 | kgsl_cmdstream_freememontimestamp | Free GPU mem when timestamp reached | 0x11871e |
| 14 | kgsl_cmdstream_waittimestampevent | Block until timestamp event | 0x11877e |
| 15 | kgsl_cmdstream_writewindow | Write command window register | 0x1187de |
| 16 | kgsl_context_create | Create GPU rendering context | 0x11884a |
| 17 | kgsl_context_destroy | Destroy GPU rendering context | 0x1188a6 |
| 18 | kgsl_sharedmem_alloc | Allocate GPU shared memory | 0x118910 |
| 19 | kgsl_sharedmem_free | Free GPU shared memory | 0x118980 |
| 20 | kgsl_sharedmem_read | Read from GPU shared memory | 0x118cf4 |
| 21 | kgsl_sharedmem_write | Write to GPU shared memory | 0x118d78 |
| 22 | kgsl_sharedmem_set | Memset GPU shared memory | 0x118dee |
| 23 | kgsl_sharedmem_cacheoperation | Cache flush/invalidate shared mem | 0x118e64 |
| — | *(24 not observed)* | | |
| 25 | kgsl_sharedmem_querystats | Query memory statistics | 0x118f2e |
| 26 | kgsl_notify_graphics_task | Notify graphics task of work | 0x118f8e |
| — | *(27 not observed)* | | |
| 28 | kgsl_set_timestamp | Set GPU timestamp value | 0x11901c |
| 29 | kgsl_egl_set_image_data | EGL: bind image data to surface | 0x1193f4 |
| 30 | kgsl_egl_alloc_buffers | EGL: allocate display buffers | 0x11947a |
| 31 | kgsl_egl_free_buffers | EGL: free display buffers | 0x1194d4 |
| 32 | kgsl_egl_free_surface | EGL: free surface object | 0x119532 |
| 33 | kgsl_egl_init_surface | EGL: initialize surface | 0x119588 |
| 34 | kgsl_egl_init_display | EGL: initialize display | 0x1195e8 |
| — | *(35–36 not observed)* | | |
| 37 | kgsl_egl_deinit_display | EGL: deinitialize display | 0x119646 |
| 38 | kgsl_get_next_available_buffer_id | Get next free buffer slot | 0x11969e |
| 39 | kgsl_set_back_buffer | Set back buffer for swap | 0x1196fa |
| 40 | kgsl_get_back_buffer_info | Get back buffer metadata | 0x119784 |
| 41 | kgsl_get_front_buffer_info | Get front buffer metadata | 0x119bbc |
| 42 | kgsl_release_buffer_id | Release buffer slot | 0x119c1a |
| 43 | kgsl_get_num_free_buffers | Count available buffer slots | 0x119c8e |
| 44 | kgsl_get_swap_state | Get display swap state | 0x119cf2 |
| 45 | kgsl_set_swap_state | Set swap / update buffers | 0x119d4c |

### 1.5 Argument validation (from error strings)

The wrappers include parameter checks before calling ioctl. These are
**user-space** precondition checks (they log and return before reaching
the kernel):

| Ioctl | Check | Error string VA |
|---|---|---|
| 1 (driver_enter) | hobj != 0 | 0x1182f5 "invalid hobj=0x%08x" |
| 6 (getproperty) | size ≤ max | 0x1183ca "error size=%d > %d" |
| 6 (getproperty) | value != NULL | 0x1183fe "invalid value=0x%08x" |
| 7 (setproperty) | size ≤ max | 0x11845a "error size=%d > %d" |
| 8 (regread) | value ptr != NULL | 0x1184e4 "invalid value=0x%08x" |
| 10 (waitirq) | count != 0 | 0x11855c "invalid count=0x%08x" |
| 11 (issueibcmds) | numibs ≤ max | 0x1189c6 "error numibs=%d > %d" |
| 16 (context_create) | context_id != 0 | 0x118b66 "invalid context_id" |
| 18 (sharedmem_alloc) | memdesc != NULL | 0x118c16 "invalid memdesc" |
| 19 (sharedmem_free) | memdesc != NULL | 0x118c6e "invalid memdesc" |

### 1.6 mmap interface (kdMmapRim / kdMunmapRim)

Located in mod3 near VA 0x089a74 (file 0x87aa8 = string "kdMmapRim numBytes %d").
These are OpenKODE-compatible wrappers.

Call sequence (from disassembly):
```
kdMmapRim(numBytes):
    fd = open("/dev/graphics/driver", ...)   ; BLX open (0x5f) at VA 0x089792
    addr = mmap(addr, numBytes, prot, flags, fd, offset)
                                             ; BLX mmap (0x77) at VA 0x0897be
    return addr

kdMunmapRim(addr, numBytes):
    fd = open("/dev/graphics/driver", ...)   ; BLX open (0x5f) at VA 0x0897ec
    mmap(addr, numBytes, ?, ?, fd, ?)        ; BLX mmap (0x77) at VA 0x089818
    ; (munmap via re-mmap with unmap flags, or separate syscall)
```

OWK caches the GPU fd at `[0x5087f0 + 8]` (lazy open); mod3 opens each call.

**kdMunmapRim** uses `movw r3, #0x1002` at OWK VA `0x0d1afc`:
- `0x1002` = `MAP_FIXED (0x0002) | MAP_UNMAP (0x1000)`
- `MAP_UNMAP` is a Nessus extension: turns the mmap call into an unmap
  operation (removes the mapping at the specified address).
- Debug string: `"kdMunmapRim addr 0x%08x numBytes %d"` at VA `0x0d1dc0`

**What is mapped**: KGSL shared memory buffers — GPU-accessible pages for:
- GPU command buffer memory (writeable by user, consumed by GPU)
- Framebuffer backing memory (EGL surfaces)
- GPU property reads (read-only mappings for status queries)

### 1.7 Kernel-side KGSL code and dispatch

KGSL wrapper strings appear at **two** locations in the payload:

| Region | Payload offset | Strings found |
|---|---|---|
| Region A | 0x104FD350–0x104FF096 | 83 `ioctl_kgsl_*` error strings |
| Region B | 0x11127050–0x11128D96 | Same (duplicate) |

**Server-side ioctl handler** (verified disassembly):

| Item | Payload offset |
|------|---------------:|
| Handler function entry | `0x104f2f58` |
| Initialization check   | `0x104f2f66` (`cbnz [ctx+8]`) |
| Init call if needed    | `0x104f2f6a` (`bl 0x104f2d7c`) |
| Return-on-fail (code 4)| `0x104f2f70` |
| Primary TBH dispatch (cmds 0–15) | `0x104f303a` (`tbh [pc, r1, lsl #1]`) |
| Secondary dispatch (cmds ≥ 16)   | `0x104f3136` |

The command number is read from the ioctl context struct at offset `+0x33c`.
Boundary check: `cmp r1, #0x10; bhs → secondary dispatch`.

**TBH table (commands 0–15):**

| Index | Handler offset | Function |
|------:|---------------:|----------|
|   0   | `0x104f305e` | (default/NOP) |
|   1   | `0x104f3146` | driver_enter |
|   2   | `0x104f3206` | driver_exit |
|   3   | `0x104f3302` | device_start |
|   4   | `0x104f358e` | device_stop |
|   5   | `0x104f36c8` | device_idle |
|   6   | `0x104f38d0` | device_getproperty |
|   7   | `0x104f38d0` | device_setproperty (same entry as 6) |
|   8   | `0x104f3bce` | device_regread |
|   9   | `0x104f3c36` | device_regwrite |
|  10   | `0x104f3c9c` | device_waitirq |
|  11   | `0x104f3dec` | cmdstream_issueibcmds |
|  12   | `0x104f3f0a` | cmdstream_readtimestamp |
|  13   | `0x104f4028` | cmdstream_freememontimestamp |
|  14   | `0x104f414a` | cmdstream_waittimestampevent |
|  15   | `0x104f4290` | cmdstream_writewindow |

Commands 27, 35, 36 are absent from both wrappers and server error strings.

### 1.8 Access checks

**Static evidence**:

- Device table flags=0x01 (same as /dev/null, /dev/root) — no elevated
  privilege flag (contrast: /dev/system has flags=0x08).
- User-space wrappers validate argument pointers (memdesc, value, hobj)
  but these are pre-call sanity checks, not security gates.
- No UID, task policy, or capability checks are visible in the user-space
  wrapper code.
- Kernel-side handler code at VA 0x4BE2BF4C was not deeply disassembled
  (code/data alignment uncertainty in the high-VA payload region).

**Conclusion**: `/dev/graphics/driver` appears accessible to any user-mode
process that can reach its path in the VFS namespace. The ioctl request
numbers (1–45) are simple integers — no obfuscation. The kernel-side access
checks (if any) are in the handler code and need device testing or deeper
kernel disassembly to confirm.

---

## 2. `/dev/filemap`

### 2.1 Device table entry

Payload offset 0x310b2d8:

| Field | Value | Notes |
|---|---|---|
| type_id | 0x05 (5) | |
| flags | 0x01 | Normal access |
| block_size | 0x4000 | |
| ptr_A | VA 0x4AE3B025 | File 0x0003B025 |
| path | `/dev/filemap` | At payload 0x310b2eb |
| handler1 | VA 0x4BE2BE40 | File 0x0102BE40, type 0x21 |
| handler2 | VA 0x4BE2BE54 | File 0x0102BE54, type 0x20 |
| extra | VA 0x4BE375C8 | File 0x010375C8 (command dispatch) |

### 2.2 User-mode references

**None found in any user-mode module.**

Searched all four ELFs (mod0, mod1/OWK, mod2/JSC, mod3) for the string
"filemap" and the path "/dev/filemap" — zero hits. The only references are:

| Location | String | Context |
|---|---|---|
| Payload 0x300c1d7 | "filemap" | VFS device type name registry |
| Payload 0x310b2eb | "/dev/filemap" | Device registration table |
| Payload 0x9a8439 | "EFS file map failed" | Qualcomm EFS error (unrelated) |

### 2.3 Kernel handler: extra_ptr dispatch (VA 0x4BE375C8)

The extra_ptr handler was partially disassembled (file 0x010375C8):

- Reads a command byte from the caller's argument structure at [sp+0x1C]
- Compares against 0x17 (max command number = 23 subcommands)
- Command 1: stores a single byte at context+0x66
- Other commands: dispatches to 0x4BFE2E24 with (context+0x53, data, cmd_id)
- Returns status codes: 0x99 (success?), 0xA6 (invalid command), 0xA5 (sub-error)
- Calls 0x4BE453A2 with argument 0x22

This suggests `/dev/filemap` supports up to 23 subcommands for internal
memory-mapping operations.

### 2.4 Relationship to EFS and NAND

The "EFS file map failed" string at payload 0x9a8439 is in the Qualcomm
Embedded File System (EFS) region — the radio/modem side. The `/dev/filemap`
device is likely the apps-core counterpart: a kernel-internal device that
maps NAND-backed file regions into kernel address space for the VFS layer.

The block_size=0x4000 (16 KB) matches the page size for memory-mapped file
I/O regions.

### 2.5 Cross-VFS mapping capability

**Can a user process map files outside its VFS view?**

No static evidence supports this:

1. **No user-mode code opens /dev/filemap** — zero references in OWK,
   JSC, NFC, or the EGL/KGSL module.
2. The handler at 0x4BE375C8 accepts a command byte and context pointer,
   suggesting it operates on kernel-internal file mapping descriptors, not
   arbitrary user-supplied paths.
3. The device is not referenced by the bridge code or any service channel.

**Conclusion**: `/dev/filemap` appears to be a kernel-internal device for
managing memory-mapped views of files on NAND/EFS. It is not used by any
user-mode module. Whether `open("/dev/filemap")` would succeed from user
space cannot be determined statically (flags=0x01 does not explicitly forbid
it, but no user code attempts it).

---

## 3. `/dev/channel`

### 3.1 Device table entry

Payload offset 0x310b26c:

| Field | Value | Notes |
|---|---|---|
| type_id | 0x03 (3) | |
| flags | **0x40** | Unique — IPC endpoint flag |
| block_size | 0x4000 | |
| ptr_A | VA 0x4AE0FA13 | File 0x0000FA13 |
| path | `/dev/channel` | At payload 0x310b280 |
| handler1 | VA 0x4BE2BDD8 | File 0x0102BDD8, type 0x21 |
| handler2 | VA 0x4BE2BDEC | File 0x0102BDEC, type 0x20 |
| extra | VA 0x4BE0A390 | File 0x0100A390 (IPC dispatch) |

The flags=0x40 is unique to `/dev/channel` — it marks this as an IPC
endpoint device with special open semantics (the VFS maps `/services/<name>`
paths to this driver).

### 3.2 User-mode references (via `/services/` paths)

The channel device is **not opened directly** as `/dev/channel`. Instead,
user-mode code opens **named service endpoints** under `/services/`:

| Path | Module(s) | VA of string | Purpose |
|---|---|---|---|
| `/services/jvm` | mod3, OWK, mod0 | mod3: 0x5980, OWK: 0xb6fac, mod0: 0x33c3c | Bridge IPC to JVM |
| `/services/nfc` | mod0 | 0x3ae74 | NFC hardware service |
| `/services/input` | mod0 | 0x3ec40 | Input (touch/keyboard) service |
| `/services/windowmanager` | OWK | 0x1d3504 | Window/display manager |

### 3.3 Channel open/read/write protocol (from NFC code, mod0)

The mod0 NFC module provides the clearest channel usage pattern
(strings at file 0x38e88–0x393c0):

```
1. fd = open("/services/nfc")           ; opens a channel to the NFC service
   → "Opening /services/nfc channel"

2. query_ch = dup/open(...)             ; second channel for queries
   → "Query channel %d opened"

3. poll(query_ch)                       ; wait for data
   → "Could not poll NFC service: %s"

4. read(query_ch, &var_id)             ; read state variable identifier
   → "Could not read state variable id on query channel: %s"
   → "Got query for var: %u"
   → "Var %u=%s"

5. write(query_ch, response)            ; write response
   → "Could read write command response on query channel: %d"

--- Shared memory setup (for bulk data transfer) ---

6. key = ftok(path)                     ; IPC key for shared memory
   → "Obtained shared memory key for command data: 0x%x"

7. shmid = shmget(key, size, flags)     ; create shared memory segment
   → "Obtained shared memory region for command data: 0x%x"

8. ptr = shmat(shmid)                   ; attach shared memory
   → "Attached to shared memory region: 0x%x"

9. os_ch = open(...)                    ; OS command channel
   → "OS channel %d opened"

10. write(os_ch, shm_details)           ; tell kernel about shared memory
    → "WRiting shared memory details to OS"

11. thread = create_thread(query_loop)  ; start async processing
    → "Starting query processing loop thread"

12. read(os_ch, &cmd)                   ; receive commands from kernel
    → "Could read command details on NFC service: %s"

13. write(os_ch, response)              ; send command response
    → "Could read write command response on NFC service"
```

**Key observations**:
- Channels use standard `open`/`read`/`write`/`poll` syscalls, NOT ioctl
- Multiple independent channels can be opened to the same service
  (query channel vs OS channel serve different roles)
- Shared memory (`ftok`/`shmget`/`shmat` = `IPC_API_SHMEM_DATA`) is used
  alongside channels for bulk data transfer
- The service registers its shared memory details with the OS via a
  channel write
- Asynchronous processing uses threads with a polling loop

### 3.4 Handler code (VA 0x4BE2BDD8)

Partial disassembly of handler1 (file 0x0102BDD8):

```
0x4BE2BDD8: PUSH {r3, r4, r5, r6, r7, lr}
            MOV  r5, r0           ; VFS context
            MOV  r4, r1           ; user buffer
            MOV  r7, r2           ; operation type
            MOV  r6, r3           ; extra param
            BLX  0x4BFE5680       ; VFS validation (Mgrlcdl.c region)
            CMP  r0, #0
            BEQ  fail
            LDRB r1, [r5]         ; check type tag at context byte 0
            CMP  r1, #0x10        ; must be channel type (0x10)
            BNE  error
            LDRB r0, [r4]         ; check type tag at buffer byte 0
            CMP  r0, #0x10        ; must also be channel type
            BNE  error
            LDR  r0, [sp, #0x18]  ; caller param from stack
            MOV  r1, r6
            BLX  0x4BFE5A24       ; VFS operation dispatch
            POP  {r3, r4, r5, r6, r7, pc}
```

The handler validates both the VFS context and user buffer type tags
(must be 0x10 = channel device type), then delegates to the VFS
operation dispatcher.

### 3.5 Reachable services

From static analysis of all four user-mode ELFs:

| Service | Used by | Purpose |
|---|---|---|
| jvm | OWK, mod3, mod0 | JVM bridge (native ↔ Java IPC) |
| nfc | mod0 | NFC controller + SE access |
| input | mod0 | Input event delivery |
| windowmanager | OWK | Display/window management |

Additional services likely exist (registered by other system tasks not
in the ELFs analyzed) but cannot be enumerated statically. A device test
with `readdir("/services/")` would reveal the complete list.

### 3.6 Access checks

- The device table flags=0x40 is unique to `/dev/channel`. Whether this
  grants additional privileges or restricts access is not clear from the
  device table structure alone.
- The handler checks type tags (0x10) on both the VFS context and the
  user buffer — structural validation, not a permission check.
- No UID/task-policy checks are visible in the disassembled handler stub.
- The actual permission enforcement may be in the service-specific server
  code (each service decides what operations to allow on its channels).

---

## 4. Native ↔ JVM Bridge

### 4.1 Source and location

Source: `R:\bbnsl\bridge\src\Bridge.cpp` (string at mod3 VA 0x0058AC)
Utility: `R:\bbnsl\util\BBNSLThreading.h` (string at mod3 VA 0x00587C)

The bridge code is present in all three user-mode modules that need JVM
communication:

| Module | FIFO path string VA | /services/jvm string VA |
|---|---|---|
| mod3 (EGL) | 0x5900 | 0x5980 |
| OWK | 0xb6f2c | 0xb6fac |
| mod0 (NFC) | 0x33bbc | 0x33c3c |

### 4.2 FIFO naming pattern

**Primary**: `/sys/fifo/bridge_%x_%x`

The two `%x` format specifiers are populated at runtime. Based on the
"bridge::connect started off with m_channelID: %d" log message, they are
likely `(processID, channelID)` or `(channelID, direction)`.

**Secondary** (OWK only): `/sys/fifo/event_muxed_%x_%x` at OWK VA 0xfb038 —
used for multiplexed event delivery from JVM to WebKit.

### 4.3 Bridge connect protocol

Reconstructed from strings and syscall cross-references in mod3 (Bridge.cpp
region, file 0x2000–0x4000):

```
bridge::connect(channelID):
    log("bridge::connect started off with m_channelID: %d", channelID)

    // Step 1: Create named FIFO
    path = sprintf("/sys/fifo/bridge_%x_%x", id1, id2)
    err = mkfifo(path, mode)             ; syscall 0x46 at mod3 VA 0x19428c
    if err:
        log("failed to create %s: %d")
        log("Failed to create fifo")
        return error

    // Step 2: Open FIFO for reading
    rd_fd = open(path, O_RDONLY)         ; BLX open (0x5f) at VA 0x00575e
    if err:
        log("failed to open fifo for reading: %d")

    // Step 3: Open FIFO for writing
    wr_fd = open(path, O_WRONLY)         ; BLX open (0x5f) at VA 0x00577e
    if err:
        log("failed to open fifo for writing: %d")

    // Step 4: Open channel to JVM service
    ch_fd = open("/services/jvm")        ; BLX open (0x5f) at VA 0x0057a8
    if err:
        log("channel open failed: %d")

    // Step 5: Configure with fcntl (likely F_SETFL for non-blocking)
    fcntl(fd, ...)                       ; syscall 0x4a, 2 calls from bridge
```

Syscalls used by the bridge area:
- `open` (0x5f): 3 calls (read FIFO, write FIFO, /services/jvm channel)
- `close` (0x5a): 3 calls (cleanup)
- `mkfifo` (0x46): 1 call (create the bridge FIFO)
- `fcntl` (0x4a): 2 calls (probably `F_SETFL` for non-blocking mode)
- `yield` (0x1c): 3 calls (cooperative scheduling during connect)

### 4.4 Handshake and framing

**Handshake**: The bridge opens the `/services/jvm` channel AND creates a
named FIFO. The JVM side is expected to discover and open the other end of
the FIFO (using the same naming convention). The channelID provided by the
JVM upon channel open is the coordination mechanism.

**Message framing**: Not fully recoverable from static analysis alone. The
`ChannelDatagram` C++ class exists in OWK (mangled name at VA 0x4e65e9:
`N10blackberry6bridge15ChannelDatagramE`), suggesting datagrams with embedded
type/length headers. The channel protocol (§3.3) shows structured read/write
with state variable IDs and command bytes.

The FIFO path likely carries bulk data or event streams, while the
`/services/jvm` channel carries control messages and handshake data.

### 4.5 Shared memory (BridgeManager)

After FIFO-based handshake, bulk data transfer uses POSIX shared memory.
All three native modules statically link the bridge library from
`R:\bbnsl\bridge\src\`:

| Source file | Payload copies |
|-------------|---------------|
| `BridgeManager.cpp` | strings at `0x102F_ACBC`+ |
| `BridgeConnection.cpp` | strings at `0x102F_A900`+ |
| `BridgeWorker.cpp` | strings at `0x102F_B400`+ |

**BridgeManager::registerBridge** flow:

1. `ftok("BridgeManager", key)` → shmem key (string at `0x102F_AD88`)
2. `shmget(key, size, ...)` → segment (`"shmget error: %d"` at `0x102F_ADA4`)
3. `shmat(shmid, ...)` → attach (`"shmat error: %d"` at `0x102F_ADB8`)
4. `"attaching to shmem of size %d"` / `"attached to shmem"` (`0x102F_AE04`+)

**OlympiaWebKitHeap** (payload `0x103E_2274`): named shmem region for
WebKit, via `ftok("OlympiaWebKitHeap") → shmget → shmat`.

**Kernel-side primitives** (payload, via VA mapping):

| Function | File offset | VA | Purpose |
|----------|------------|-----|---------|
| `RimShMemCreateToken` | `0x0031_D3B0` | — | Creates shmem access token |
| `RimShMemMapAttach` | `0x0031_D3D0` | — | Attaches via token |
| `RimShMemDetach` | `0x0031_D480` | — | Detaches |

### 4.6 CREATE datagram structure

The handshake uses a `ChannelDatagram` class (mangled at OWK VA `0x4e65e9`:
`N10blackberry6bridge15ChannelDatagramE`).

**CREATE message** (type=1, subtype=0, from OWK VA `0x0B6DEE`–`0x0B7050`):
1. channelID (4 bytes, from `this->+0x0C`)
2. bridgeType (8 bytes, from vtable `[this][+0x1C]`)
3. Three additional context values appended via DataList

**Handshake validation** (OWK VA `0x0B7036`):
- Response must be a system datagram (`isSystemDatagram` at `0x0B7038`)
- Type must be 1 (CREATE_ACK) (`cmp r0, #1` at `0x0B7044`)
- On rejection: `"bridge connection request was rejected by jvm"` (`0x0B70AA`)

Error strings at each step:

| Condition | String |
|-----------|--------|
| send fails | `"failed to send bridge create message to jvm"` |
| timeout | `"timed out waiting for jvm to respond"` |
| not system datagram | `"expected system datagram"` |
| wrong type | `"expected CREATE_ACK datagram"` |
| rejected | `"request was rejected by jvm"` |

The FIFO path is **unlinked** immediately after both ends are opened
(OWK VA `0x0B6DCA`: call to unlink trampoline `0x25E9AC`).

### 4.7 Trust boundary

**Who creates the bridge?**

Each native module (OWK, mod3, mod0) has its own copy of the bridge code
(from the `bbnsl` static library) and creates its own FIFO and channel
connection independently. The JVM (accessible via `/services/jvm`) is the
server; native modules are clients.

**Can an arbitrary native module connect?**

The `/services/jvm` path is a string constant, not dynamically discovered.
Any process that can:
1. Call `open("/services/jvm")` (requires VFS access to `/services/`)
2. Call `mkfifo("/sys/fifo/bridge_%x_%x")` (requires VFS access to `/sys/fifo/`)
3. Use a valid channelID (assigned by the JVM upon channel open)

can establish a bridge connection.

**Trust layers identified:**
1. Kernel device-open policy for `/services/jvm`
2. FIFO permission bits (`0x180` = owner-only) + immediate unlinking after open
3. Kernel-mediated shmem tokens (`RimShMemCreateToken`)
4. Per-task syscall table restrictions (`NESSUS_PER_TASK_SYSCALLS=1`)
5. FCSE hardware address-space isolation (`MMU_BASE_PID=40`)
6. Closed system assumption: only authorised tasks exist

**No cryptographic or capability-based handshake** was found between the
native bridge and the JVM. Whether the JVM validates the caller's identity
(task ID, module signature) is not determinable from static analysis —
permission enforcement may reside in the JVM service itself.

---

## 5. Full device table (decoded)

Decoded from the device registration table at payload 0x310b200:

| # | Entry offset | Path | Type | Flags | BlkSz | ClassPtr | H1 VA | H1 file | H1 sz |
|--:|:------------|:-----|-----:|------:|------:|:---------|:------|:--------|------:|
| 0 | `0x310b20c` | /dev/root | 1 | 0x01 | 0x3000 | `0x4AEFD341` | `0x4BE2BD6D` | `0x0102BD6D` | 27 |
| 1 | `0x310b23c` | /dev/system | 2 | 0x08 | 0x2000 | `0x4AE192BB` | `0x4BE2BDA3` | `0x0102BDA3` | 25 |
| 2 | `0x310b270` | /dev/channel | 3 | 0x40 | 0x4000 | `0x4AE0FA13` | `0x4BE2BDD8` | `0x0102BDD8` | 20 |
| 3 | `0x310b2a8` | /dev/tty | 4 | 0x14 | 0x4000 | `0x4AE3B0AA` | `0x4BE2BE08` | `0x0102BE08` | 24 |
| 4 | `0x310b2dc` | /dev/filemap | 5 | 0x01 | 0x4000 | `0x4AE3B025` | `0x4BE2BE40` | `0x0102BE40` | 20 |
| 5 | `0x310b314` | /dev/null | 6 | 0x01 | 0x4000 | `0x4AE1927D` | `0x4BE2BE71` | `0x0102BE71` | 23 |
| 6 | `0x310b348` | /dev/zero | 7 | 0x01 | 0x4000 | `0x4AE5F207` | `0x4BE2BEA5` | `0x0102BEA5` | 23 |
| 7 | `0x310b37c` | /dev/entropy | 8 | 0x01 | 0x4000 | `0x4AE3B0A2` | `0x4BE2BEDC` | `0x0102BEDC` | 20 |
| 8 | `0x310b3b4` | /dev/fifo | 9 | 0x40 | 0x4000 | `0x4AE3B020` | `0x4BE2BF0D` | `0x0102BF0D` | 23 |
| 9 | `0x310b3e8` | /dev/graphics/driver | 10 | 0x01 | 0x4000 | `0x4AE3B046` | `0x4BE2BF4C` | `0x0102BF4C` | 12 |
| 10| `0x310b428` | /dev/usb/mux | 14 | 0x04 | 0x4000 | `0x4AE1C0C6` | `0x4BE2BF78` | `0x0102BF78` | 20 |
| 11| `0x310b460` | /dev/nfc | 13 | 0x01 | 0x4000 | `0x4AE1C03D` | `0x4BE2BFA8` | `0x0102BFA8` | 24 |
| 12| `0x310b494` | /dev/usd | 20 | 0x02 | 0x3000 | `0x4AE3AFF5` | `0x4BE2BFDC` | `0x0102BFDC` | 28 |
| 13| `0x310b4c4` | /dev/mmc | 21 | 0x03 | 0x3000 | `0x4AE1C047` | `0x4BE2C010` | `0x0102C010` | 28 |
| 14| `0x310b4f4` | /dev/debugF | 15 | 0x40 | 0x4000 | `0x4AE1C078` | (varies) | — | — |

Handler stubs are **contiguous** in the payload: each handler's size field
matches the byte gap to the next handler VA (verified). The entire handler
stub block spans file `0x0102BD6D`–`0x0102C03C`.

VA mapping (confirmed by disassembly): `file_offset = VA − 0x4AE00000`.

Device table flags key (inferred):
- 0x01 = Standard access
- 0x02 = Block device
- 0x03 = Block + something
- 0x04 = USB device
- 0x08 = Privileged/kernel-only (/dev/system)
- 0x14 = TTY
- 0x40 = IPC/multiplexed (/dev/channel, /dev/fifo, /dev/debugF)

---

## 6. Safe next-step summary

| Interface | Reachable? | Access flag | Persistent storage? | Kernel memory? | Safe to probe? | Notes |
|---|---|---|---|---|---|---|
| `/dev/graphics/driver` ioctl | **Yes** | 0x01 | No | GPU sharedmem | **Yes** | ioctl 6 (getproperty) is read-only |
| `/dev/graphics/driver` mmap | **Yes** | 0x01 | No | GPU pages | **Yes** | read mmap return value |
| `/dev/filemap` | **Unknown** | 0x01 | Possibly (NAND) | Possibly | **Cautious** | No user code opens it; try open |
| `/services/*` (channel) | **Yes** | 0x40 (IPC) | No | No | **Yes** | readdir /services/ first |
| `/sys/fifo/bridge_*` | **Yes** | mkfifo/open | No | No | **Yes** | readdir /sys/fifo/ |
| `/services/jvm` | **Yes** | channel | No | No | **Careful** | Read-only first |
| `/services/nfc` | **Yes** | channel | No | No | **Yes** | NFC state query |
| `/dev/system` | **No** | 0x08 | Yes (flash) | No | **No** | Privileged flag |
| `/dev/root` | Unknown | 0x01 | Yes (boot) | No | **Cautious** | Not used by user code |
| `/dev/tty` | **Yes** | 0x14 | No | No | **Yes** | Standard TTY |
| `/dev/null` | **Yes** | 0x01 | No | No | **Yes** | Standard null |
| `/dev/nfc` | **Yes** | 0x01 | No | No | **Yes** | NFC hardware |
| `/dev/usb/mux` | **Yes** | 0x04 | No | No | **Cautious** | Could affect USB |
| `/dev/usd` | **Yes** | 0x02 | Yes (SD card) | No | **Yes** | Block read safe |
| `/dev/zero` | **Yes** | 0x01 | No | No | **Yes** | Standard zero |
| `/dev/entropy` | **Yes** | 0x01 | No | No | **Yes** | RNG source |
| `/dev/fifo` | **Yes** | 0x40 | No | No | **Yes** | Named pipe backend |
| `/dev/mmc` | Unknown | 0x03 | Yes (eMMC) | No | **Cautious** | Internal flash |
| `/dev/debugF` | Unknown | 0x40 | No | No | **Cautious** | Debug facility |

### Recommended device test sequence

1. **`readdir("/services/")`** — enumerate all service channel endpoints
2. **`readdir("/sys/fifo/")`** — list active FIFOs (bridge topology)
3. **`open("/dev/filemap")` → check return** — does user-mode open succeed?
4. **`open("/dev/graphics/driver") + ioctl(fd, 6, ...)`** — KGSL getproperty
   (read-only) confirms ioctl mechanism and request encoding
5. **`open("/services/jvm") + read(fd, buf, N)`** — channel handshake probe
6. **`open("/dev/usd") + read(fd, buf, 512)`** — SD card block read

### Open questions requiring device testing

- Does `open("/dev/filemap")` succeed from user mode?
- What is the complete list of `/services/*` endpoints?
- Do KGSL ioctl handlers check the caller's task ID or memory pool?
- Can a user process `mmap` through `/dev/graphics/driver` with arbitrary
  physical addresses, or only pre-allocated GPU buffers?
- Does the JVM validate bridge caller identity?
- What shared memory segments exist (ftok/shmget enumeration)?

---

## Appendix A: Kernel VA mapping

Scatter-loaded kernel text. Single confirmed mapping:

**`file_offset = VA − 0x4AE00000`**

| VA range | File range | Content |
|----------|-----------|---------|
| `0x4AE00000`–`0x4AEFxxxx` | `0x00000000`–`0x000Fxxxx` | Init data, class descriptors |
| `0x4BE00000`–`0x4BFFxxxx` | `0x01000000`–`0x011Fxxxx` | Handler stubs, VFS dispatch |

Verified by disassembly: handler code at predicted file offsets produces
valid Thumb matching the channel handler's `push {r3-r7,lr}; blx 0x4BFE5680`
pattern. ClassPtr entries (0x4AExxxxx) point to data structures, not code.

A third region around VA `0x4C1Cxxxx` (target of `blx 0x4BFE5680` →
eventual call) was observed but its base offset is not yet confirmed.

The scatter file is `msm7x30_scorpion.sct` (from build defines).

## Appendix B: Build defines (from mod0 compiler flags)

Key security-relevant defines extracted from the RVCT command line embedded
in mod0 (file 0x8ba5f, 7 KB of compiler flags):

| Define | Value | Relevance |
|---|---|---|
| NESSUS_PER_TASK_SYSCALLS | 1 | Each task has its own syscall table |
| KERNEL_USES_FCSE | 1 | Fast Context Switch Extension |
| MMU_BASE_PID | 40 | 40 MMU process ID slots |
| KERNEL_DATA_PROTECTION | 1 | Kernel data pages protected |
| KERNEL_DATA_PROTECTION_ON_STARTUP | 1 | Protection active from boot |
| RIM_ENCRYPT_NV_RECORDS | 1 | NV config store encrypted |
| RIM_VFS | 1 | Virtual filesystem layer |
| RIM_DYNAMIC_PAGING | 1 | Dynamic page allocation |
| RIM_VIRTUAL_MEMORY | 1 | Virtual memory management |
| VMEM_USES_MMU_API | 1 | VM uses MMU hardware |
| NESSUS_MEMPOOLS | 26 | 26 memory pools |
| USER_PROCESSES | (defined) | User-mode process support |
| IPC_API_SHMEM_DATA | 1 | Shared memory IPC |
| IPC_API_SHMEM_TRANSPORT | 1 | Shared memory transport |
| RIM_EGL | 1 | EGL graphics support |
| RIM_EGL_QCT8655 | 1 | Qualcomm 8x55 EGL variant |
| RIM_NFC_IC_SPLIT_USER_MODE_DRIVER | 1 | NFC split user/kernel |
| SCATTER | msm7x30_scorpion.sct | Linker scatter file name |
| PLATFORM_RIMBOLDR005U768 | 1 | Bold R005 platform |
| NDK_ARCH | SCORPION | Native development architecture |

## Appendix C: Full syscall cross-reference (71 entries)

Scanned from ARM pattern `E3A0C0xx EF000000 E12FFF1E` (`mov ip, #N; svc #0;
bx lr`) across all three user-mode modules. Prior-report names were assigned
by POSIX convention; device-tested names are confirmed on the actual device.
`<<` marks conflicting identifications.

| Sys# | mod0 VA | OWK VA | mod3 VA | Dev-test | Prior name |
|-----:|--------:|-------:|--------:|:---------|:-----------|
| 0x01 | — | 0x25e9c4 | — | — | exit |
| 0x02 | 0x06731c | 0x25ec40 | 0x1942d8 | — | munmap? |
| 0x03 | 0x0674d4 | 0x25ec80 | 0x194308 | — | sbrk/waitpid |
| 0x04 | 0x067344 | 0x25e9e0 | 0x1942e4 | — | read(prior) |
| 0x05 | — | 0x25e9ec | — | — | write(prior) |
| 0x06 | 0x067338 | 0x25e9d4 | 0x1941f0 | — | getpid |
| 0x08 | 0x067470 | 0x25ec4c | 0x1943c8 | — | lseek(prior) |
| 0x0a | 0x06747c | 0x25e9f8 | 0x1941fc | — | shmget |
| 0x0b | 0x06748c | 0x25ea08 | 0x19420c | — | shmat |
| 0x0c | 0x0674a4 | 0x25ec64 | 0x1943e0 | — | shmdt |
| 0x16 | — | 0x25ecb0 | 0x194510 | — | ? |
| 0x17 | 0x0674e0 | 0x25ea44 | 0x1943ec | — | sigaction |
| 0x18 | 0x067368 | 0x25ec98 | 0x1944f8 | — | alarm/timer |
| 0x1b | 0x067570 | 0x25ec58 | 0x1943d4 | — | ? |
| 0x1c | 0x06732c | 0x25e928 | 0x1941e0 | — | yield |
| 0x21 | — | 0x25ec8c | 0x1944ec | — | ? |
| 0x24 | — | 0x25ed70 | 0x1943b0 | — | ? |
| 0x26 | 0x067528 | 0x25ea74 | 0x194248 | — | ? |
| 0x27 | — | 0x25e934 | — | — | ? |
| 0x28 | 0x067380 | 0x25ecbc | 0x194314 | — | mkdir |
| 0x29 | 0x06738c | 0x25ecc8 | 0x194320 | — | rmdir |
| 0x2a | 0x067398 | 0x25edf4 | 0x19432c | — | rename |
| 0x2b | — | 0x25ecd4 | — | — | ? |
| 0x2c | 0x0673a4 | 0x25ece0 | 0x194338 | — | unlink |
| 0x2d | 0x0673b0 | 0x25ecec | 0x194344 | — | stat(prior) |
| 0x2e | 0x0673e0 | 0x25ed10 | 0x194428 | — | fstat |
| 0x2f | 0x0673f8 | 0x25ed28 | 0x194368 | — | ? |
| 0x30 | 0x0673bc | 0x25ee00 | 0x194350 | — | access |
| 0x31 | 0x0673c8 | 0x25ecf8 | 0x19451c | — | chmod |
| 0x32 | 0x0673d4 | 0x25ed04 | 0x194528 | — | chown |
| 0x33 | 0x0673ec | 0x25ee0c | 0x19435c | — | truncate |
| 0x34 | — | 0x25ed1c | — | — | ftruncate |
| 0x35 | 0x06751c | — | 0x194374 | — | ? |
| 0x37 | — | 0x25ed34 | — | — | ? |
| 0x39 | 0x0674b0 | 0x25ea20 | 0x194224 | — | socket |
| 0x3a | 0x0674bc | 0x25ea2c | 0x194230 | — | bind |
| 0x3b | 0x067350 | 0x25e940 | 0x1942f0 | — | listen |
| 0x3c | — | 0x25e94c | — | — | ? |
| 0x3d | — | 0x25e970 | — | mprotect | ? |
| 0x41 | 0x06735c | 0x25e958 | 0x1942fc | — | accept |
| 0x45 | 0x067540 | 0x25ee30 | 0x194588 | — | ioctl |
| 0x46 | 0x067430 | 0x25ed88 | 0x19428c | — | mkfifo |
| 0x47 | 0x067558 | 0x25eab0 | 0x194298 | lseek | << |
| 0x48 | 0x067448 | 0x25e99c | 0x1942b0 | read | << |
| 0x4a | 0x067458 | 0x25e9ac | 0x1942c0 | — | close(prior) |
| 0x4b | 0x067464 | 0x25eabc | 0x1942cc | write | << |
| 0x4c | — | 0x25ea8c | — | — | dup |
| 0x4d | — | 0x25ed7c | — | readdir | << |
| 0x4e | 0x067404 | 0x25ed40 | 0x194380 | — | select |
| 0x5a | 0x067414 | 0x25e980 | 0x194258 | close | ? |
| 0x5b | 0x067534 | 0x25ea80 | 0x194264 | — | ? |
| 0x5d | — | 0x25ed4c | 0x19438c | — | ? |
| 0x5e | — | 0x25ed58 | 0x194398 | — | ? |
| 0x5f | 0x067424 | 0x25e990 | 0x194274 | open | open |
| 0x60 | 0x06754c | 0x25ea98 | 0x194280 | stat | << |
| 0x61 | 0x06757c | 0x25eaa4 | 0x1943bc | — | readdir(prior) |
| 0x64 | — | 0x25ed64 | 0x1943a4 | — | ? |
| 0x65 | 0x06743c | 0x25ed94 | 0x1942a4 | — | posix_sem? |
| 0x67 | 0x0674c8 | 0x25ea38 | 0x19423c | — | thread_create |
| 0x68 | — | 0x25ec74 | 0x1944e0 | — | ? |
| 0x69 | — | 0x25eac8 | — | — | thread_detach |
| 0x71 | 0x0674f8 | 0x25ea50 | 0x194404 | — | mutex_init |
| 0x72 | 0x067510 | 0x25ea5c | 0x194410 | — | mutex_lock |
| 0x73 | 0x067374 | 0x25ea68 | 0x19441c | — | mutex_unlock |
| 0x75 | 0x067504 | 0x25e964 | 0x194504 | — | timer_create |
| 0x77 | — | 0x25ec34 | 0x1944d0 | mmap | mmap |
| 0x7c | — | 0x25e9b8 | — | — | sigwait? |
| 0x7d | — | 0x25ee18 | 0x19457c | — | ? |
| 0x7e | 0x067498 | 0x25ea14 | 0x194218 | — | sem_wait |
| 0x7f | 0x067564 | — | — | — | sem_post |
| 0x80 | 0x0674ec | 0x25eca4 | 0x1943f8 | — | sem_init |

Notes:
- `<<` marks conflicting prior/device-tested identifications
- Dual syscall sets: device-tested numbers (0x48=read, 0x4b=write, etc.)
  are the PRIMARY file I/O API; prior-report numbers (0x04=read, 0x05=write,
  etc.) are a SECONDARY set used by the RVCT retarget layer
