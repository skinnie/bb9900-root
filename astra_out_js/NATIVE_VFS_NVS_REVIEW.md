# BB 9900 OS 7.1.0.342 — Native VFS, NVS, and Interface Review

Static analysis of `chevka_payload.bin` (276 MB, apps-core firmware),
`anon_sec3_elf_342` (JSC), `OlympiaWebKit.elf` (OWK), and extracted ELF modules
(mod0–mod3).  Read-only analysis; neutral wording throughout.

---

## Platform Identity

| Property | Value | Evidence |
|----------|-------|----------|
| Kernel | OKL4 (Open Kernel Labs) L4 microkernel | `"OKL4 - (provider: Open Kernel Labs) built on Dec 12 2011"` at payload 0x6aceee |
| RTOS | Nessus v3 (RIM custom) | `-DNESSUS_KERNEL=1 -DNESSUS_KERNEL_VERSION=3` in mod0 armcc command line |
| Resource manager | Iguana server | `"iguana_server"` at payload 0x6c1232+ |
| SoC | Qualcomm MSM7x30 dual-core Scorpion | `-DPROCESSOR_MSM7X30=1 -DCORE_SCORPION=1 -DNUM_SYSTEM_PROCESSORS=2` |
| Toolchain | ARM RVCT 4.0 patch 771 | `-DTOOLSET=arm_armrvct40p771` |
| Memory isolation | MMU + FCSE, 40 PID slots | `-DKERNEL_USES_FCSE=1 -DMMU_BASE_PID=40 -DKERNEL_DATA_PROTECTION=1` |
| Syscall gating | Per-task syscall sets | `-DNESSUS_PER_TASK_SYSCALLS=1` |
| User-mode processes | Yes | `-DUSERMODE_PROCESS=1 -DUSER_PROCESSES` |

The firmware is **not QNX Neutrino**. No QNX kernel calls (ChannelCreate,
ConnectAttach, MsgSend, etc.) appear in any string table.

---

## Q1 — NVS / Persistent Config and JVM Secure Config

### Three NV layers

| Layer | Scope | Backing | User-process reachable? |
|-------|-------|---------|-------------------------|
| RIM NvStore (NVFF) | OS config, JVM flags, device identity | NAND flash mempool 3 (kernel blockmap) | **No** |
| Qualcomm NV (AMSS) | Modem/RF calibration | QC EFS (`/.efs_private/`) on modem-core | **No** |
| SetNvramBitFlag RPC | Cross-core bitflag set/query | XDR RPC apps-core ↔ modem-core | **No** |

### RIM NvStore (NVFF) detail

**Key strings:**

| Payload offset | String |
|----------------|--------|
| 0x24997c | `NVS: no NV header` |
| 0x249990 | `NVS: invalid NV cookie` |
| 0x2499a8 | `NVS: invalid NV length` |
| 0x2499c0 | `NVS: invalid NV CRC` |
| 0x249b38 | `NVS: wmis %d` |
| 0x249e68 | `NVS: %s %d` |
| 0x24a020 | `Nested NvStore Writes` |
| 0x209f98a | `NVFF cache corrupt!` |
| 0x209f99e | `Slack data left in NVFF cache` |
| 0x20d63f6 | `nvram-image-%lu.dat` |
| 0x65d208 | `NvStore Logging Off` |
| 0x65d3b6 | `NvStore Logging On` |

**Build defines:** `RIM_NVFF=1`, `RIM_NVRAM_CROSS_CORE_API=1`,
`RIM_ENCRYPT_NV_RECORDS=1`, `BSN_USES_NVRAM=1`, `NAND_MEMPOOL=1`,
`BLOCKMAP_NO_WEAR_LEVELING=1`.

**NV header validation** at payload 0x2498bc:

```
NvStore_ValidateHeader(r0=buf, r1=buf_len, r2=skip_crc):
  0x2498bc:  cmp   r0, #0            ; null check
  0x2498c4:  mov   r3, r2            ; r3 = skip_crc flag
  0x2498cc:  cmp   r1, #0x1c         ; minimum 28-byte header
  0x2498d4:  → "NVS: no NV header" if too short
  0x2498e4:  ldr   r2, [r0]          ; cookie = first 4 bytes
  0x2498e8:  movw  ip, #0x5001
  0x2498ec:  movt  ip, #0xa01b       ; expected cookie: 0xa01b5001
  0x2498f4:  cmp   r2, ip
  0x2498fc:  → "NVS: invalid NV cookie" on mismatch
  0x24990c:  ldr   r2, [r4, #4]      ; data length
  0x249910:  tst   r2, #1            ; odd = invalid
  0x249918:  movw  ip, #0xffe4
  0x24991c:  movt  ip, #3            ; max 0x3FFE4 (~256 KB)
  0x249920:  cmp   r2, ip
  0x24994c:  add   r1, r0, #0x1c     ; data at offset 28
  0x249950:  mvn   r0, #0            ; CRC seed 0xFFFFFFFF
  0x249954:  bl    0x1b9024          ; crc32_compute
  0x249958:  ldr   r1, [r4, #8]      ; stored CRC
  0x24995c:  cmp   r1, r0
  0x249964:  → "NVS: invalid NV CRC" on mismatch
```

**NV header structure (28 bytes):**

| Offset | Size | Field |
|--------|------|-------|
| 0x00 | 4 | Cookie `0xa01b5001` |
| 0x04 | 4 | Data length (even, max 0x3FFE4) |
| 0x08 | 4 | CRC32 of data region |
| 0x0c | 16 | Reserved/metadata |
| 0x1c+ | var | NV data payload (encrypted per `RIM_ENCRYPT_NV_RECORDS`) |

**NV header writer** at 0x2499d8: zeroes 28-byte header, writes cookie
0xa01b5001 at [+0], length at [+4], computes CRC32 via 0x1b9024 and stores
at [+8].

**Backing store:** mempool 3 (kernel-managed NAND blockmap). Flash I/O at
0x198180 (read), 0x19a6dc (lock), 0x19a680 (resize), 0x19a624 (alloc),
0x19a744 (free). NvStore context obtained via 0x25c214 (per-task). No VFS
path, no `/dev/` node, no syscall wrapper.

### Qualcomm NV (EFS)

| Payload offset | String |
|----------------|--------|
| 0x6fc652 | `/.efs_private` |
| 0x6fc666 | `/.efs_private/iter` |
| 0x9a7324 | `mgp_nv_efs.c` |
| 0x9a7333 | `MGP_NV_EFS: Invalid item id: %d` |
| 0x725922 | `ghdi_nvmem_nv_status_map[NV_READONLY_S] == GHDI_READONLY` |
| 0x1dee70a | `RIM_NV_read task_wait_handler is NULL for item %d` |

Accessed through the `ghdi_nvmem` task (~0x725600). Per-task wait handler;
apps-core reaches QC NV via XDR RPC to modem-core.

### Cross-core NVRAM RPC

`SetNvramBitFlag` / `IsNvramBitFlagSet` at 0x114c36e use XDR-encoded RPC:
`xdr_call_msg_start` → `XDR_SEND_ENUM` (item) → `XDR_SEND_INT` (value) →
`XDR_MSG_SEND`. Internal OS-to-OS IPC.

### JVM secure config

The JVM config function near 0x1a0400 uses **obfuscated 64-bit hash keys**:

```
  movw  r1, #0x12ca
  movt  r1, #0x34ed    ; key_lo = 0x34ed12ca
  movw  r0, #0x540d
  movt  r0, #0x6446    ; key_hi = 0x6446540d
  bl    0x1928b4        ; config_property_lookup (hash-keyed store)
```

Function at 0x1928b4 is called repeatedly with different key pairs (r0, r1)
and an integer value (r2). Property "names" are pre-hashed and never appear
as strings. After setting properties, the code reads JVM context struct
[r10, #0x70] (secure-device flag) and formats `"JVM: secure dev=%d app=%d"`
at 0x1a05bc.

**JVM secure/debug toggles** at 0x65d1f0: `Secure Device Mode On/Off`,
`Diag Mode On/Off`, `Debug Mode On/Off`, `Secure App Mode On/Off`,
`Heap Randomization Off`, `Sanity Check Off`. These are boot-time kernel
decisions stored in NvStore, not runtime-configurable from user Java code.

---

## Q2 — VFS Root Registration: /system and /store

### VFS namespace init table (payload 0x300c100)

| Offset | Path | Notes |
|--------|------|-------|
| 0x300c145 | `fstype=1` | extfs |
| 0x300c14e | `fstype=2` | romfs (read-only) |
| 0x300c157 | `fstype=4` | block / FAT |
| 0x300c160 | `fstype=6` | — |
| 0x300c169 | `/sys/media` | media subtree |
| 0x300c174 | `/usr/lib` | |
| 0x300c17d | `/dev/usb` | |
| 0x300c186 | `/sys/media/mmc` | eMMC media root |
| 0x300c195 | `/proc` | process info |
| 0x300c19b | `/etc` | |
| 0x300c1a0 | `/media/usd` | microSD mount point |
| 0x300c1ab | `/usr/lib/locale` | |
| 0x300c1bb | `/var/log` | |
| 0x300c1c4 | `/sys/sem` | kernel semaphores |
| 0x300c1cd | `/sys/fifo` | kernel FIFOs |
| 0x300c1d7 | `filemap` | filemap device type |
| 0x300c1df | `/tmp` | |
| 0x300c1e4 | `/app` | application code |
| 0x300c1e9 | `/var` | |
| 0x300c1ee | `/usr` | |
| 0x300c1f3 | `/dev/graphics` | |
| 0x300c201 | `/services` | IPC namespace |
| 0x300c20b | `/proc/fs` | filesystem info |
| 0x300c214 | `sockfs` | socket pseudo-FS type |
| 0x300c21b | `/sys/encodings` | |
| 0x300c22a | `/sys` | |
| 0x300c22f | `/sys/net` | |
| 0x300c238 | `/etc/default` | |
| 0x300c245 | `/sys/font` | |
| 0x300c24f | `/dev` | |

**`/store` and `/system` do NOT appear in this native VFS init table.**

### /store and /system are Java-layer virtual roots

Evidence:
- `FILE_SYSTEM_STORE_ROOT_STR` at 0xc5db2f6
- `FILE_SYSTEM_SDCARD_ROOT_STR` at 0xc5db2da
- `FILE_SYSTEM_ROOTS` at 0xe0c3312
- Java `file:///store/home/user/...`, `file:///system/...`, `file:///SDCard/...`

The Java FileConnection API resolves these roots to native backing:
- `store_mmc` (0x2fed19f) — primary eMMC
- `store_sd` (0x2fed1b9) — SD card
- `store_flash` (0x2fed1dc) — raw flash

A native NDK process cannot `open("/store/file")` or `open("/system/file")`.

### /dev/system is a block device

`/dev/system` (type 2, flag 0x08) at 0x310b24b is a **raw block device node**
for the system partition, not a walkable directory. Used by the kernel FS layer.

### Native mount points (from fs_mpoint.c area at 0x15cf812)

| Mount point | Description |
|-------------|-------------|
| `fs:/card0` | SD card root |
| `/mmc1` | primary eMMC |
| `drmoma:` | OMA DRM mount |
| `drm_ms_lic:` | MS DRM license |
| `mtp:` | MTP protocol mount |
| `usr_sfs:` | user Secure File System |
| `sys_sfs:` | system Secure File System |

### File access paths for native processes

| Path | Via native open()? | Via JVM bridge? | Via USB/DFTP? |
|------|--------------------|-----------------|---------------|
| `/store/...` | **No** | Yes (`file:///store/...`) | Yes |
| `/system/...` | **No** | Yes (`file:///system/...`) | Yes |
| `/SDCard/...` | **No** | Yes (`file:///SDCard/...`) | Yes |
| `/dev/system` | Privileged only (flag 0x08) | N/A | N/A |
| `/sys/fifo/...` | Yes | Used by bridge | N/A |
| `/services/jvm` | Yes | Used by bridge | N/A |

The romfs is the boot root filesystem (`"Couldn't mount romfs as root!"` at
0x17a3094). eMMC partitions mounted on top at boot. FSMount/FSUnmount at
0x114af1a are ONC-RPC calls between apps and modem processors.

---

## Q3 — Device Nodes, Service Endpoints, and IPC

### Device registration table (payload 0x310b200)

| Type ID | Path | Flags | Block size | Notes |
|---------|------|-------|------------|-------|
| 0x01 | `/dev/root` | 0x01 | 0x3000 | Root filesystem device |
| 0x02 | `/dev/system` | 0x08 | 0x2000 | System partition; **flag 0x08 unique** |
| 0x03 | `/dev/channel` | 0x40 | 0x4000 | IPC channel endpoint |
| 0x05 | `/dev/tty` | 0x01 | 0x4000 | Serial/console |
| 0x06 | `/dev/filemap` | 0x01 | 0x4000 | Memory-mapped file I/O |
| 0x07 | `/dev/null` | 0x01 | 0x4000 | Null sink |
| 0x08 | `/dev/zero` | 0x01 | 0x4000 | Zero source |
| 0x09 | `/dev/entropy` | 0x40 | 0x4000 | RNG (all modules use it) |
| 0x0A | `/dev/fifo` | 0x01 | 0x4000 | FIFO/pipe endpoint |
| 0x0D | `/dev/usb/mux` | 0x01 | 0x4000 | USB multiplexer (DFTP) |
| 0x0E | `/dev/graphics/driver` | 0x04 | 0x4000 | GPU (Qualcomm Adreno/KGSL) |
| 0x0F | `/dev/debugF` | 0x40 | 0x4000 | Debug interface |
| 0x14 | `/dev/nfc` | 0x02 | 0x3000 | NFC controller |
| 0x15 | `/dev/usd` | 0x03 | 0x3000 | microSD card |
| 0x15 | `/dev/mmc` | 0x03 | 0x3000 | eMMC |
| — | `/dev/sock` | — | — | Socket interface (second table at 0x310b55f) |

### /services/ endpoints

| Path | Used by | Purpose |
|------|---------|---------|
| `/services/jvm` | OWK, mod0, mod1, mod3 | JVM service channel |
| `/services/windowmanager` | OWK, mod1 | Window manager events |
| `/services/nfc` | mod0 | NFC service + shmem |
| `/services/input` | mod0 | Input event delivery |

### /sys/ IPC paths

| Path pattern | Purpose |
|--------------|---------|
| `/sys/fifo/bridge_%x_%x` | Per-process bidirectional FIFO (native ↔ JVM) |
| `/sys/fifo/event_muxed_%x_%x` | Muxed event FIFO |
| `/sys/sem/Fifo.%x.%d.%s` | Named semaphore for FIFO sync |
| `/sys/sem/OOM.%u.%u` | OOM handler semaphore |

### Syscall table (ARM SVC #0, number in ip/r12)

Each trampoline: `mov ip, #N; svc #0; bx lr` (ARM mode).

| # (hex) | Wrapper VA (OWK) | Wrapper VA (mod0) | Function |
|---------|------------------|-------------------|----------|
| 0x01 | 0x25f84c | — | exit |
| 0x04 | 0x25f868 | 0x67344 | read |
| 0x05 | 0x25f874 | — | write |
| 0x06 | 0x25f85c | 0x67338 | getpid |
| 0x08 | 0x25fac8 | 0x67470 | lseek |
| 0x0A | 0x25f880 | 0x6747c | shmget |
| 0x0B | 0x25f890 | 0x6748c | shmat |
| 0x0C | 0x25fae0 | 0x674a4 | shmdt |
| 0x17 | 0x25f8cc | 0x674e0 | sigaction |
| 0x1C | 0x25f7b0 | 0x6732c | stat (or getuid) |
| 0x28 | 0x25fb38 | 0x67380 | mkdir |
| 0x29 | 0x25fb44 | 0x6738c | rmdir |
| 0x2A | 0x25fc70 | 0x67398 | rename |
| 0x2C | 0x25fb5c | 0x673a4 | unlink |
| 0x2D | 0x25fb68 | 0x673b0 | stat |
| 0x2E | 0x25fb8c | 0x673e0 | fstat |
| 0x30 | 0x25fc7c | 0x673bc | access |
| 0x39 | 0x25f8a8 | 0x674b0 | socket |
| 0x3A | 0x25f8b4 | 0x674bc | bind |
| 0x3B | 0x25f7c8 | 0x67350 | listen |
| 0x41 | 0x25f7e0 | 0x6735c | accept |
| **0x45** | — | **0x67540** | **ioctl / CUserIoctl** |
| **0x46** | **0x25fc04** | **0x67430** | **name_open** |
| 0x47 | 0x25f938 | 0x67558 | name_attach |
| **0x4A** | 0x25f834 | 0x67458 | **close** |
| 0x4B | 0x25f944 | 0x67464 | fcntl |
| 0x4E | 0x25fbbc | 0x67404 | select |
| **0x5F** | **0x25f818** | **0x67424** | **open** |
| 0x60 | 0x25f920 | 0x6754c | opendir |
| 0x61 | 0x25f92c | 0x6757c | readdir |
| **0x67** | 0x25f8c0 | 0x674c8 | **thread_create** |
| 0x71 | 0x25f8d8 | 0x674f8 | mutex_init |
| 0x72 | 0x25f8e4 | 0x67510 | mutex_lock |
| 0x73 | 0x25f8f0 | 0x67374 | mutex_unlock |
| **0x77** | 0x25fab0 | — | **mmap** |
| 0x7E | 0x25f89c | 0x67498 | sem_wait |
| 0x7F | — | 0x67564 | sem_post |
| 0x80 | 0x25fb20 | 0x674ec | sem_init |

Syscall dispatch confirmed by `"Unhandled User SYSCALL at %p"` at 0x6a52ae
and `"send_syscall_ipc"` at 0x6a4716 (L4 IPC-based dispatch).

### Per-interface protocol

**`/dev/graphics/driver`** — opened O_RDWR (flags 3) via syscall 0x5F.
kdMmapRim (OWK VA 0xd1638): open → mmap (syscall 0x77, PROT_RW, MAP_SHARED).
kdMunmapRim (VA 0xd168e): mmap with MAP_FIXED|MAP_UNMAP (0x1002).
KGSL ioctl wrappers: `ioctl_kgsl_driver_enter/exit`,
`ioctl_kgsl_device_start/stop/idle/getproperty/setproperty`,
`ioctl_kgsl_device_regread/regwrite`, `ioctl_kgsl_cmdstream_issueibcmds`,
`ioctl_kgsl_sharedmem_alloc/free/read/write/set/cacheoperation`,
`ioctl_kgsl_context_create/destroy`, `ioctl_kgsl_egl_*`.

**`/dev/nfc`** — opened via wrapper at mod0 VA 0x304c → allocates device
context from table at 0x8e9d0 → `open(path, flags, 0x1ff)` via syscall 0x5F.
All NFC operations via CUserIoctl (syscall 0x45): P14P3Driver, P14P4Driver,
P15P3Driver, PFeliCa, PEmul. mod0 built with
`-DRIM_NFC_IC_SPLIT_USER_MODE_DRIVER=1`.

**`/dev/filemap`** — registered at 0x310b2eb with read handler (0x21) and
write handler (0x20). The general-purpose memory-mapping interface. Code opens
the device and uses ioctl to establish mappings.

**`/dev/usb/mux`** — Thumb code at payload 0x23e1486 opens and operates on it.
Backend for DFTP file service (Desktop Manager). User processes talk to the
mux *service*, not the device directly.

**`/sys/fifo/bridge_%x_%x`** — opened by all native modules. Pattern at OWK
VA 0xb6904: format path with pid+id → try name_open (syscall 0x46) → if
ENOENT, open with O_RDONLY|O_CREAT (0x81) for read end, O_WRONLY|O_CREAT
(0x82) for write end → open `/services/jvm` (flags 1, mode 0x100).

**`/services/jvm`** — opened as `open("/services/jvm", 1 /*O_WRONLY*/, 0x100)`.
Used by all native modules.

**`/services/windowmanager`** — WMInitEvents at OWK VA 0x1d3058:
`open("/services/windowmanager", 1, 0x100)`. Singleton fd cached at 0x50b220.

**`/services/nfc`** — opened by mod0, with shmget/shmat setup:
`"BridgeManager::registerBridge attaching to shmem"`.

### IPC mechanism (hybrid model)

1. **Named FIFOs** (`/sys/fifo/bridge_%x_%x`): bidirectional native ↔ JVM pipes
2. **Service channels** (`/services/*`): named endpoints opened like files
3. **Shared memory** (shmget/shmat/shmdt, syscalls 0x0A/0x0B/0x0C): bulk data
4. **Named semaphores** (`/sys/sem/Fifo.%x.%d.%s`): FIFO synchronization
5. **CUserIoctl** (syscall 0x45): device control (NFC, GPU)
6. **mmap** (syscall 0x77): GPU memory mapping via `/dev/graphics/driver`

---

## Q4 — Native Wrappers: ioctl, mmap, Threads, Mount, Environment

### Linked .o stubs (from payload strings)

| Category | Objects |
|----------|---------|
| File I/O | `open.o`, `close.o`, `read.o`, `write.o`, `lseek.o`, `fstat.o`, `stat.o`, `unlink.o`, `dup.o` |
| Directory | `ismount.o` |
| Threads | `pthread.o`, `pthread_join.o`, `_thread_create.o`, `_thread_exit.o`, `_thread_block.o`, `_thread_wake.o`, `_thread_key_create.o`, `_thread_set_sched_param.o`, `sched_yield.o` |
| Semaphores | `sem_open.o`, `sem_close.o`, `sem_unlink.o`, `sem_init.o`, `sem_destroy.o`, `sem_wait.o`, `sem_trywait.o`, `sem_post.o` |
| IPC/FIFO | `mkfifo.o`, `poll.o`, `ftok.o` |
| Shared mem | `shmat.o`, `shmdt.o`, `shmget.o` |
| ioctl | `ioctl.o`, `ioctl6.o` |
| Signals | `signal.o`, `_sigaction.o`, `_raise.o` |
| Memory | `malloc.o`, `sbrk.o` |
| Process | `getpid.o`, `_exit.o`, `abort.o` |

**Notable absences:** no `mmap.o`, `mprotect.o`, `munmap.o`, `fork.o`,
`exec*.o`, `spawn.o`, `mount.o`, `chroot.o`, `chdir.o`.

### ioctl / devctl

Generic ioctl via `ioctl.o` / `ioctl6.o` (the 6-argument extended variant).
CUserIoctl target is syscall 0x45. Available to user-mode processes.

KGSL GPU ioctl layer in OWK (file offsets 0x1a4a08–0x1a6600) and mod3: opens
`/dev/graphics/driver` then issues ~25 distinct `ioctl_kgsl_*` commands
(driver enter/exit, device start/stop/idle, register read/write, command
stream issue/wait, shared memory alloc/free/read/write, EGL surface ops,
context create/destroy). Same Qualcomm Adreno KGSL interface as Android on
MSM7x30.

Modem-side ioctls (DCD, CAD audio, LOC_MW GPS, I2C) are AMSS internals, not
reachable from the app processor.

### mmap / memory mapping

No POSIX mmap. Three mechanisms:

1. **`/dev/filemap`** (device type 0x06) — general-purpose; opened as a device
   node, mapping established via ioctl.
2. **kdMmapRim** (OWK file 0xcf970, mod3 file 0x87aa8) — GPU-specific; opens
   `/dev/graphics/driver` then mmap (syscall 0x77, MAP_SHARED). Unmap via
   mmap with MAP_FIXED|MAP_UNMAP (0x1002).
3. **RimShMem\* / SysV shm\*** — `RimShMemCreateToken`, `RimShMemMapAttach`,
   `RimShMemDetach` at payload 0x31d3b0–0x31d480; linked `shmat.o`/`shmdt.o`/
   `shmget.o`.

JSC `ExecutableAllocator` (JIT code) allocation mechanism unknown — may use
`/dev/filemap`.

### Process / thread creation

**No fork/exec/spawn.** Single-process multi-threaded model.

Thread creation hierarchy:
- `_thread_create` (kernel trap) → `pthread_create` (POSIX shim) →
  `kdThreadCreate` (OpenKODE) → `os_thread_create_ex` (multimedia).
- kdThreadCreate strings: OWK 0xcf1bc, mod3 0x872f4.
- Synchronization: POSIX mutexes/condvars/semaphores (named+unnamed), Rim
  semaphores (`RimSemaphoreOpen/Close/Lock/Unlock`), OpenKODE
  (`kdThreadMutexCreate`, `kdThreadSemCreate`), atomics (`atomic.o`),
  critical sections (`critical.o`).

### Mount / namespace

**No user-accessible mount.** No `mount.o`, `chroot.o`, `chdir.o`. Filesystem
topology fixed at boot: romfs as root (`"Couldn't mount romfs as root!"` at
0x17a3094), eMMC partitions mounted on top. FSMount/FSUnmount (0x114af1a) are
XDR RPC between apps-core and modem-core. No path-space or namespace switching
(`pathmgr_*`, `pivot_root`, etc.) found.

### RVCT retarget layer

OWK file 0xedfcc–0xee0cc: `RV open(%s,%x)`, `RV close(%d)`, fallback messages
for read/write/seek/ensure/flen/tmpnam (`"RV libc's write() requires
retarget"`, etc.). `BlackBerry::Platform::File` (OWK 0x10a0–0x1344) wraps
retargeted ops: open, fopen, stat, unlink, rmdir, opendir, mkdir, write,
tmpnam.

### Environment

Minimal and fixed:
- `XTERM=ANSI` (payload 0x300c131)
- `SSH=.ssh` (payload 0x300c13c)
- `BRIDGE_SHM_USAGE` (OWK 0x3374, mod1 0x3374) — controls bridge shared
  memory sizing.

No `setenv.o`/`getenv.o`. No `LD_LIBRARY_PATH` or dynamic linker. All modules
statically linked.

### Module wrapper distribution

| Module | Key wrappers |
|--------|-------------|
| Payload (OS core) | Full POSIX .o stubs, Rim* API, FSMount RPC, NVS, device table, kernel syscall dispatch |
| JSC (sec3/mod2) | ThreadSpecific, ExecutableAllocator, /dev/entropy |
| OWK (mod1) | BB::Platform::File, RVCT retarget, kdThread*, kdMmap*, KGSL ioctl, Bridge, sem_*, poll, /dev/graphics/driver |
| mod0 (NFC) | /dev/nfc open/ioctl, sem_*, pthread_key_create, /services/nfc+shmem |
| mod3 (EGL/KGSL) | kdThread*, kdMmap*, KGSL ioctl, Bridge, /services/jvm, /dev/entropy |

---

## Interface Reachability Summary

| Interface | Reachable from user native process? | Notes |
|-----------|-------------------------------------|-------|
| `/dev/root` | Via JVM | Java Connector.open routes through it |
| `/dev/system` | **Restricted** (flag 0x08) | System partition; unique flag suggests privileged access |
| `/dev/channel` | Yes | General IPC primitive |
| `/dev/tty` | Yes | Console |
| `/dev/filemap` | Yes | General-purpose memory mapping |
| `/dev/null` | Yes | Standard utility |
| `/dev/zero` | Yes | Standard utility |
| `/dev/entropy` | Yes | All modules use it |
| `/dev/fifo` | Yes | FIFO creation |
| `/dev/graphics/driver` | Yes | OWK (user-mode) opens, mmaps, and ioctls |
| `/dev/usb/mux` | Service-mediated | Via mux service, not direct |
| `/dev/nfc` | Yes | mod0 is user-mode (`USERMODE_PROCESS=1`, `SPLIT_USER_MODE_DRIVER=1`) |
| `/dev/usd`, `/dev/mmc` | Unclear | Likely VFS-mediated |
| `/dev/debugF` | **Restricted** | Debug builds |
| `/dev/sock` | Yes | Via Java networking APIs |
| `/services/jvm` | Yes | All native modules connect |
| `/services/windowmanager` | Yes | OWK connects |
| `/services/nfc` | Yes | mod0 connects + shmem |
| `/services/input` | Yes | mod0 connects |
| `/sys/fifo/bridge_%x_%x` | Yes | Primary native ↔ JVM IPC |
| `/sys/sem/*` | Yes | Synchronization primitives |
| CUserIoctl (syscall 0x45) | Yes | Device control for any opened device |
| mmap (syscall 0x77) | Yes | GPU memory via `/dev/graphics/driver` |
| shmget/shmat (0x0A/0x0B) | Yes | Inter-process shared memory |
| NvStore (NVFF) | **No** | Kernel mempool 3, no VFS path |
| QC NV (AMSS EFS) | **No** | Modem-core only |
| NVRAM RPC (XDR) | **No** | OS-to-OS IPC |
| JVM config (0x1928b4) | **No** | Supervisor, obfuscated hash keys |
| mount/umount | **No** | Kernel-only; no user wrapper |
| fork/exec/spawn | **N/A** | Not present in the firmware |
| `/store/...`, `/system/...` | **No** (native) | Java-layer virtual roots; native `open()` impossible |
