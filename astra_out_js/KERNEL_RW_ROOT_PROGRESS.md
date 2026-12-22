# Kernel R/W and root progress — live findings (2026-12-22)

This is a live-progress companion to `KERNEL_RW_ROOT_TASK.md`. It records
concrete addresses and structures observed on the stock 7.1.0.342 device.

## Confirmed primitives

1. Browser-process ARM shellcode via the JSArray sort UAF.
2. KGSL arbitrary kernel read/write through the OWK production wrappers
   (`driver_enter` → `device_start` → `sharedmem_alloc` → forged `memdesc`
   with `word2 = 0xffffffff` → `sharedmem_read`/`sharedmem_write`).
3. Controlled **kernel-mode ARM code execution**:
   - place code at `V+0x60` in the RX page `V = (DBUF+0x4000) & ~0xfff`
   - patch a live file-operations read slot (e.g. `/dev/null` `0x4be375fc`)
     to `V+0x60`
   - trigger native `read(2)`
   - verified by writing `0xdeadbeef` to kernel data `0x4be2bd80`
   - original marker and slot restored in the same stage

## Live VFS / storage structures

### Mount path cache nodes

`media/mmc` (`/store`, `/dev/mmc1`):

- node base `0x60500464`
- hash `+0x14` = `0x60500478` → `0x0af43183` (`vfs_hash("media/mmc")`)
- length `+0x18` = `0x6050047c` → `9`
- name `+0x1c` = `0x60500480` → `0x605004b8` (`media/mmc`)
- mount object `+0x20` = `0x60500484` → `0x605004ec`

`sys/media/mmc` (`/system`, `/dev/mmc2`):

- node base `0x605005a4`
- hash `+0x14` = `0x605005b8` → `0x01f641f3`
- length `+0x18` = `0x605005bc` → `0x0d`
- name `+0x1c` = `0x605005c0` → `0x605005f8`
- mount object `+0x20` = `0x605005c4` → `0x60500630`

The list root is `0x4be37558`; entries link through node `+0x08` and `+0x0c`.
Renaming `media/mmc` to the 9-byte same-length alias `tmp/mmc12` and changing
its hash to `0x03644d02` allowed a safe open/readdir of `/store` after which
the node was restored.

### Device table (`0x4be2bd54`, 15 × `0x34` entries)

| Idx | Path | Type | Flags | Block | Extra file ops |
|---:|---|---:|---:|---:|---|
| 0 | `/dev/root` | 1 | 1 | `0x3000` | 0 |
| 1 | `/dev/system` | 2 | 8 | `0x2000` | 0 |
| 2 | `/dev/channel` | 3 | `0x40` | `0x4000` | `0x4be0a390` |
| 3 | `/dev/tty` | 4 | `0x14` | `0x4000` | `0x4c6ec5f0` |
| 4 | `/dev/filemap` | 5 | 1 | `0x4000` | `0x4be375c8` |
| 5 | `/dev/null` | 6 | 1 | `0x4000` | `0x4be375f4` |
| 6 | `/dev/zero` | 7 | 1 | `0x4000` | `0x4be37620` |
| 7 | `/dev/entropy` | 8 | 1 | `0x4000` | `0x4be3759c` |
| 8 | `/dev/fifo` | 9 | `0x40` | `0x4000` | `0x4be37680` |
| 9 | `/dev/graphics/driver` | 10 | 1 | `0x4000` | `0x4be376e4` |
| 10 | `/dev/usb/mux` | 14 | 4 | `0x4000` | `0x4be37654` |
| 11 | `/dev/nfc` | 13 | 1 | `0x4000` | `0x4be0f384` |
| 12 | `/dev/usd` | 20 | 2 | `0x3000` | 0 |
| 13 | `/dev/mmc` | 21 | 3 | `0x3000` | 0 |
| 14 | `/dev/debug` | 15 | `0x40` | `0x4000` | `0x4be376ac` |

The class pointers of `/dev/root` and `/dev/system` are strings `"root"` and
`"system"`, not code pointers. Without an `extra` file-ops table, generic
`read()` on those nodes returns `-1`.

### File operations slot order

From `/dev/null` (`0x4be375f4`), `/dev/zero` (`0x4be37620`), `/dev/filemap`
(`0x4be375c8`):

- `+0x00` open
- `+0x04` close
- `+0x08` read
- `+0x0c` write
- `+0x10` lseek

Short shared stubs at `0x4a1fa93c`:

- `0x4a1fa93d` / `0x4a1fa941` / `0x4a1fa945` / `0x4a1fa993` etc: return 0
- `0x4a1fa98b`: `movs r0, r2; bx lr` (return third arg)
- `0x4a1fa98f`: `movs r0, r1; bx lr` (return second arg)

Live redirection test: patching `0x4be375fc` from `0x4a1fa945` to
`0x4a1fa98b` changed `/dev/null` read from `0` to `0x40`; restoring returned
it to `0`.

### Mount / FAT objects

- mount objects: `0x605004ec` (mmc1), `0x60500630` (mmc2), `0x60500130` (root)
- FAT ops table: `0x4be2c144` (many Thumb handler pointers)
- global VFS ops: `0x4be0f34c`
- mount config: `0x4be2c100`
- volume objects:
  - `0x4af170d0` = `mmc_user` (mount `0x605004ec`)
  - `0x4af1712c` = `mmc_system` (mount `0x60500630`)
  - `0x4af16c1c` = `root` (mount `0x60500130`)
- per-fstype dispatch table `0x4be08448` (7 entries):
  - `[0] 0x4ab97344`
  - `[1] 0x4ab97234`
  - `[2] 0x4ab97234`
  - `[3] 0x4ab97344`
  - `[4] 0x4ab97234`
  - `[5] 0x4ab97234`
  - `[6] 0x4ab97234`
- wrappers near `0x49d774d2`, `0x49d7751e`, `0x49d77550` load
  `table[index]` and call object methods at offsets such as `+0x14`, `+0x18`.

## Open questions for persistence

1. Resolve objects `0x4ab97344` / `0x4ab97234` and their method slots to find
   raw block/NAND read/write callbacks or NVS-backed storage functions.
2. Determine whether module-store or NVS data can be reached from kernel
   context without a signed boot-chain patch.
3. Identify a reboot-persistent trigger (auto-start module, NVS setting,
   preload/startup mechanism) or install a persistent rootkit if raw storage
   access is obtained.
4. Verify write-through on the `/store` alias (mmc1) in addition to `/system`
   (mmc2), which is already known writable.

## Safety restrictions

- Never open `/services/*`.
- Never `stat`/`open` `/media/*`; use the `/tmp/mmc12` mount alias.
- Never `readdir()` on `/dev/*` device nodes.
- Never `mmap` `/dev/graphics/driver` with a non-zero offset.
- Keep every test reversible and zero raw scratch before returning.
