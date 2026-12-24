# BB 9900 Project Status — 2026-12-24

Canonical, up-to-date snapshot of the project. Supersedes older handoff notes
where they conflict.

## Latest update — system-wide TLS 1.2 in-place patch (2026-12-24)

- **Working TLS 1.2 PRF/Finished baseline:** in-memory patches to stock
  `net_rim_crypto-10` (P5/P8 digest code, D1/D6 data, `Finished` transcript
  length 32) make the stock stack complete the TLS 1.2 handshake with the
  test server. `analyze3` verifies `dig sha256`, `mac sha1`,
  `iv 16 implicit`, `macok True`, `vdmatch True` (Finished `len=48`).
- **Explicit-IV record framing (in progress):** patched
  `SSLRecordProtocol.generateEncryptor` (logical `0x63a7`, P6 `+0x537`)
  and `SSLBlockDecryptor.read` (logical `0x205f`, P2 `+0x1ef`). Byte-level
  write readback is verified (`byte0=0x0e`, `byte4=0x0c→0x7c`), but the
  first post-patch ClientHello still fails before emission: TCP accepts,
  no ClientHello bytes, server times out, phone stays alive.
- **Isolated cause:** `getEncryptorEngine()` is declared as the interface
  `BlockEncryptorEngine` (crypto-1 class #17, only `encrypt`,
  `getBlockLength`, `getAlgorithm`). Calling `engine.setIV(iv)` via
  `invokevirtual_short slot4` on that interface-typed local is invalid;
  `setIV` exists only on the concrete `AESCBCEncryptorEngine` /
  `CBCEncryptorEngine`. Cache-clean (`DCCIMVAC` before `ICIALLU`) was also
  added; the clean fallback is `ENC_v4` (no `engine.setIV`, prepend
  `state.getIV().getData()` bytes) plus the decryptor extra-block shift.
- **Details / external repo review:** see
  [FINDINGS_2026-12-24.md](FINDINGS_2026-12-24.md). Related external
  projects: `wumbomumbo/SocketTLS` (app-level TLS 1.2 fallback/reference,
  not system-wide) and `stanw47/Blackberry-9930-Research` (9930
  boot-chain/RRT/browser research cross-check; note its NVS `0x32` claim
  conflicts with live 9900 behavior where `0x32` is a clock offset).

## Prior update — persistent re-entry and persistence validation (2026-12-22)

- **USB mass storage was the post-reboot `/store` blocker**: the alias and
  `/store` enumeration failed while `BLACKBERRY1/2` were mounted on the host;
  unplugging USB restored the alias immediately (stages 130/132).
- **VFS path-cache nodes enumerated** (stage 134): `sys/net`, `media/usd`,
  `media/mmc` (`/store`, node `0x60500464`, mount `0x605004ec`), and
  `sys/media/mmc` (`/system`, node `0x605005a4`, mount `0x60500630`).
- **`/store` writes persist across a real reboot**: `/store/tmp/p138.txt`
  (`PERSIST_STAGE138`) and `/store/applications/BP3.cod` (valid COD header)
  were written via the alias and read back after reboot (stages 138–141).
- **NVS writes persist across a real reboot**: tag `8 = 0x53454731` was
  written, verified, persisted across reboot, then deleted cleanly
  (stages 142–148). The write path commits internally (`0x4024aaf4` calls
  `0x4024a96c`).
- **NVS tag `0x32` is a time offset, not the signing policy**: `0x401a24cc`
  adds `ctx+0x198/0x19c` (tag `0x32`) to the clock from `0x401a244c`;
  `0x401a22d0` similarly adds `ctx+0x1a0/0x1a4/0x1a8` (tag `0x31`). The low
  word of tag `0x32` changes with time. Do not write it as a policy bypass.
- **Unsigned module auto-start remains blocked**: `BootProbe` (module 158,
  `uid=0x6B2A91ED`) installed via JavaLoader/OTA but produced no boot beacon;
  dummy signatures (`0x33`, `0x545252`) were rejected by JavaLoader (`0x6f`);
  `/store/applications/BP3.cod` was not auto-loaded. Round-2/3 offline reviews
  found no data-only RRT/signature bypass.
- **Reboot-persistent one-tap root re-entry is proven**: a home-screen
  shortcut stored in DB `0x41` (Icon Arrangement) points to
  `http://192.168.1.73:8080/reentry`; after a clean shutdown/power-on the
  shortcut persisted, loaded `/reentry`, and ran the full browser exploit
  chain (`REENTRY_LOADED` … `REENTRY_DONE`). Browser history also persisted.
- **Current position:** in-session root, persistent `/store` and NVS writes,
  and one-tap browser re-entry are all confirmed. Remaining gap is fully
  automatic zero-touch boot execution, blocked by the RRT signature gate.
  Practical persistent-control progress is ~90%.

## Major update — kernel code execution + safe `/store` access (2026-12-22)

- **Arbitrary kernel R/W** via KGSL shared-memory wrappers and a forged
  `memdesc` remains stable.
- **Controlled kernel-mode ARM code execution is confirmed** (stage 96):
  a stub at `V+0x60` in the already-RX exploit page was invoked as the
  `/dev/null` read handler. It wrote `0xdeadbeef` to kernel data
  `0x4be2bd80`; the marker was read back through KGSL, then the original
  word and `/dev/null` read slot (`0x4a1fa945`) were restored cleanly.
- **Live file-ops redirection verified** (stage 95): `/dev/null` read slot
  `0x4be375fc` patched to `0x4a1fa98b` changed read return `0` → `0x40`;
  restore returned it to `0`.
- **Safe native `/store` alias verified** (stage 90): temporarily renaming
  the live mount node `media/mmc` (`0x60500464`) to `tmp/mmc12` and changing
  its hash (`0x60500478`) let the browser open the mmc1 root; the mount name
  was restored before reads. `/store` (mmc1) and `/system` (mmc2) are both
  accessible without ever opening a `/media/*` path.
- **Device table and VFS structures mapped**: 15-entry runtime device table
  at `0x4be2bd54`; file-ops slot order (open/close/read/write/lseek);
  FAT ops at `0x4be2c144`; volume objects at `0x4af170d0` / `0x4af1712c`;
  per-fstype dispatch table at `0x4be08448` pointing to objects
  `0x4ab97344` / `0x4ab97234`.
- **Current position:** in-session root/control is achieved; ~75–80% overall
  toward the final aim. The remaining gap is **reboot-persistent root**
  (raw block/NAND/NVS or module-store access and a persistent startup
  mechanism). See `FINDINGS_2026-12-22.md` and
  `astra_out_js/KERNEL_RW_ROOT_PROGRESS.md`.

## Major update — native ARM code execution (2026-12-21)

- The browser JavaScriptCore `Array.prototype.sort` UAF chain now achieves
  **native ARM code execution on stock 7.1.0.342**.
- Full on-device proof: `S16_GOT 305419896 type=number` / `S16_SUCCESS`
  after:
  - addrof + `A_S` leak + fake `SparseArrayValueMap` arbitrary read/write,
  - fake `JSArray` vtable -> OWK callback gadget `0x39de94`,
  - JSC `reprotectRegion` (`0x6542fc`) -> syscall `0x3d` at OWK `0x25e970`
    with `prot=5` (RX),
  - ARM shellcode executed from the reclaimed `A_S` heap page, restored the
    original `JSArray` vtable, wrote `0x12345678` marker into `C[0]`, and
    returned cleanly to JavaScript.
- Key correction: named-property `.zzz` dispatch uses JSArray vtable slot
  **`+0x58`** (`JSArray::getOwnPropertySlot`, `0x685393`); `+0x5c`
  (`0x685187`) is `getOwnPropertySlotByIndex`.
- Reproducer: `astra_out_js/sort_codeexec_stage16.js` /
  `.html`. Full write-up: `FINDINGS_2026-12-21.md`.
- Next goal: use browser-process native execution for OS/root escalation
  (inspect credentials/syscalls, device/file access, privileged service IPC).

## Device baseline

- **Device:** BlackBerry Bold 9900 (Dakota), HWID `0x07001204`.
- **Firmware on device:** stock chevka **7.1.0.342 / OSBL 5.1.0.276**
  (build stamp `Mar 10 2012 17:44:15`, payload offset `0x180`).
- **Recovery:** stock `autoloader_9900_for_chevka.exe` on the Windows P5Q
  machine. Confirmed working after the 2026-12-20 restore incident.
- **Current state:** device recovered and booted to BBOS (`0fca:8004`),
  `DFTP CreationInfo` = `7.1.0.342`.

## What works (stock firmware, no OS patches)

- **DFTP file transfer:** `LIST/GET/PUT/DELETE` on `/system/` and `/store/`
  (`/SDCard/` only if a card is mounted; currently it is not).
  `dftp.py` / `bb9900_push_certs.py`.
- **Unsigned COD loading:** CODs with no signature section load via
  `bjavaloader` as long as they avoid native/secure APIs. `bbtls.cod`
  (standalone TLS 1.2, Bouncy Castle J2ME) works.
- **Device/Desktop/Bypass/DFTP/JavaLoader/BootLoader/RAMLoader USB channel
  mapping** and Barry protocol (see README).
- **LDR/RAMLoader NAND write mechanics:** proven sequence
  B0 handshake → preamble → `EE` (mode=2 per block) → 5×`FD` → `C0` → `EF`,
  with optional `DC` CRC readback.
- **Full stock OS-image restore via LDR:** blocks `0x179..0x48B` (787 blocks)
  can be written from `chevka_payload.bin`; verification via DC CRCs.
  `ldr_restore_full.py`.
- **DC CRC32 oracle:** `DC(block,count,aux)` computes CRC-32 (reflected poly
  `0xEDB88320`, init=`aux`, no final xor, little-endian) over 64 KiB blocks.
  Valid single-block range: `0x49..0x1500` except `0x14a..0x178`.
  `count>1` only range-checks the start, allowing cumulative CRCs across
  hidden ranges. All 64 KiB blocks `0x179..0x48B` match the chevka payload
  (modulo deliberate patches); no duplicate/fallback OSBL copy exists in any
  DC-readable block. Hidden regions: `0x0..0x48` (SBL/BootROM area) and
  `0x14a..0x178` (only `0x14a/0x14b/0x178` nonzero; `0x14c..0x177` erased).

## Bootloader / OSBL patch route — closed unless a new SBL bypass appears

- Patched OSBL builds **v7, v9, v10, v11** all flashed correctly (USB capture
  verified patched bytes in NAND) but the device gives **5 red blinks** and
  stays `0fca:0001`; it does not execute the patched OSBL.
- v9 added `verifySigsBeforeLoad` (payload `0x1ACEAC`) to v8's `validate_code`
  patch; v10/v11 zeroed 2/4 SFI header u16 counts (`0x2AC..0x2B3`) with no
  effect. The boot chain enforces the RIMOS signature trailers over the OS
  image.
- Static RE of OSBL (342 payload; `VA = 0x40000000 + payload_offset - 0xC`):
  - `verifySigsBeforeLoad`  VA `0x401ACEA0` (pay `0x1ACEAC`)
  - `Ce_CodeSigning_verify` VA `0x401AD42C` (pay `0x1AD438`)
  - `hash_verify_loop`      VA `0x401AC46C` (pay `0x1AC478`)
  - `validate_code`         VA `0x4018D210` (pay `0x18D21C`)
  - `load_verify_fn`        VA `0x401ADB9C` calls `verifySigsBeforeLoad` at
    `0x401ADD20`
- **Code-signing policy getter** (live lead for a non-flash bypass):
  VA `0x401a45a8` returns `[obj+0x70] ? 1 : [obj+0x78]`, where
  `obj = *(u32*)0x47800390`; `Ce_CodeSigning_verify` calls it at
  `0x401ad8ac`; if result is 0 it calls `0x401ad3e0` (bootstrap fallback,
  returns acceptance). Writer sites observed at `0x4019c89c` (+0x78),
  `0x401a016c` (+0x70), `0x401a01f8` (+0x78). Initialization/persistence
  source still needs tracing.
- **Other boot-chain dead ends:**
  - E5/CREAD returns per-session transformed bytes; E4 keys the session with
    random 32-byte material (`0x40004158 -> 0x4000426c -> 0x40020408`, RC4
    object at `0x40049468`) that is never returned; cipher key not derivable
    from E4 reply.
  - Unsigned `LDRAppend_nosig.bin` uploads through EOW/JUMP, then device
    resets to `0001` (BootROM rejects at/after JUMP).
  - Signed loader + post-EOW RAM patch also resets to `0001` (JUMP
    re-verifies the image in RAM).
  - Qualcomm dload `05c6:9008` unreachable.
  - DC start overflow (`0x10000..0x20000` returns zero CRC, no wrap; negative
    /`0x80000000`/`0x100000` rejected `CE03`).
  - RAMLoader command fuzz: `0xd1` no reply, `0xd2` wedges session.

## Browser JavaScriptCore path — primary active lead

**CVE-2012-3748-class `Array.prototype.sort` comparator-reentrancy UAF exists
in the Olympia JavaScriptCore shipped in 342 AND 1098, and is confirmed live
on hardware on the 9900.**

- Engine: `sfi_extract/anon_sec3_elf` (8,074,044 B, ELF32 ARM, RO vaddr
  `0x630000`, file off `0x34`, size `0x79fadc`). 1098's embedded JSC ELF is at
  SFI file offset `0x36c4634` (RO size `0x7af000`, build stamp Oct 21 2013
  12:57:02). Despite the later date, the sort builtin (`0x6782e4`), the
  `JSArray::sort` implementation (`0x68650a`, 0x520 bytes) and tree insert
  (`0xbdef7c`) are **byte-identical** between 342 and 1098 — no backport.
- Vulnerable flow in `0x68650a`:
  - `0x68650e`: caches `r5 = JSArray::m_storage` (`JSArray+0x34`).
  - `0x68651a`: `ArrayStorage+0x00` = `m_length`; `0x686522` loads
    `JSArray+0x2c` = `m_vectorLength`; `0x686530` computes
    `min(length, vectorLength)`.
  - Element collection (`0x686768..0x6867de`) reads vector elements from
    cached `r5` and calls tree insert `0xbdef7c`, which invokes the JS
    comparator.
  - After callback: `0x6867e4` checks `m_sparseValueMap`; dense path
    (`0x6867ec beq 0x686896`) keeps stale `r5`; sparse path reloads
    `m_storage` at `0x686826`.
  - Dense write-back writes through stale `r5`: real values at `0x68691a`,
    undefined tag `0xfffffffa` at `0x6869b2`, hole tag `0xfffffff9` at
    `0x6869cc`, `m_numValuesInVector` at `0x6869e0`. Write count is fixed
    pre-callback (`min(length, vectorLength)`), so it is a bounded stale write.
- Layout: `JSArray`: `+0x2c` `m_vectorLength`, `+0x34` `m_storage`.
  `ArrayStorage`: `+0x00` `m_length`, `+0x04` `m_numValuesInVector`,
  `+0x08` `m_sparseValueMap`, `+0x18` inline `m_vector` payload,
  `+0x1c` JSValue tag (8 B per value).
- **On-device confirmations (stock 342, browser over HTTP on
  2026-12-20):**
  - Control page (sort without growth): `CONTROL_SORT_OK` / `CONTROL_DONE`.
  - Simple trigger (`arr[512]=2000000` in first comparator, no spray):
    completes silently (`calls=342 len=513`), no crash.
  - Reclamation oracle (after freeing old storage, spray 500 same-size
    `Math.PI` arrays inside comparator): **`CHANGED_VICTIMS=1 first=0`** and
    `v[63]=1000001` — controlled cross-object write into a live victim
    `ArrayStorage` confirmed on the 9900.
- Constraints: JSVALUE32_64 tag + NaN purification prevents directly storing
  forged object cell tags (`0xfffffffe`), the "no fakeobj" barrier reported by
  the Discord researcher (BBOS 6.0.0.448 Bundle 1879) and pwn.dog's 9780
  write-up. 342 exposes `ArrayBuffer` but no typed-array views
  (`Uint8Array`/`Uint32Array`/`DataView` absent).
- **Completed 2026-12-21:** addrof, `A_S` leak, fake sparse-map arbitrary
  read/write, fake `JSArray` vtable dispatch, `reprotectRegion` RX mapping,
  ARM shellcode execution, and clean marker readback all confirmed on
  hardware. See `FINDINGS_2026-12-21.md` and
  `astra_out_js/sort_codeexec_stage16.js`. Next work is OS/root escalation
  from the browser process.
- Docs/code: `astra_out_js/JS_SORT_REVIEW.md`, `astra_out_js/js_sort_map.py`,
  `astra_out_js/sort_reentrancy_test.html`,
  `astra_out_js/sort_reclaim_test.html`,
  `astra_out_js/sort_addrof_test.html`; CVE references in
  `FINDINGS_2026-12-20.md`.

## Post-exploit browser sandbox reconnaissance (2026-12-21)

- **GC-safe native syscall harness:** browser shellcode calls OS syscalls
  directly from the reclaimed RX page:
  `open 0x5f`, `close 0x5a`, `read 0x48`, `write 0x4b`, `stat 0x60`,
  `fstat 0x61`, `lseek 0x47`, `readdir 0x4d`, `mkdir 0x4c`, `unlink 0x4a`,
  `rmdir 0x69`, `mprotect 0x3d`, `ftruncate 0x24`, `isatty 0x26`,
  `mmap 0x77` (6 args via stack), `poll 0x65`.
- **GC stability fix:** restore `C`/`D` vtables and `C+0x08`/`D+0x08`
  (original zero), and have shellcode set `C.m_vectorLength = 12000` after
  trigger so GC cannot scan past `D`'s 12,000-element storage. Raw dirent/stat
  scratch is zeroed after copying values out as safe subnormal doubles.
- **Browser sandbox root (ephemeral):** `/` contains
  `app, dev, etc, media, proc, services, sys, tmp, usr, var`.
  `/app` empty; `/etc/default` and `/usr/lib` only contain `locale`;
  `/var/log` empty; `/tmp`, `/etc` writes disappear after reboot.
- **Full `/dev` list:** `graphics, usb, root, system, channel, tty,
  filemap, null, zero, entropy, fifo, nfc, usd, mmc, debug, sock,
  usd1, mmc1, mmc2`. Opening nodes is safe; `read()` returns `-1`,
  `mmap(/dev/mmc1)` returned `-1`.
- **`/services` list:** `jvm, RemoteControl, windowmanager, bugdisp, mux,
  nfc, input, dhcpd`. Stat-only is safe.
- **Offline interface review:** `astra_out_js/NATIVE_VFS_NVS_REVIEW.md`
  (Claude) identifies the platform as OKL4/L4 microkernel + Nessus v3
  (MMU/FCSE, per-task syscall sets, no fork/exec/mount); NVS lives in kernel
  mempool 3 with no VFS/syscall path; `/dev/system` is restricted;
  `/dev/graphics/driver` (KGSL) and `/dev/channel`/`/dev/filemap` are
  user-reachable; `/sys/fifo/bridge_*` + `/services/jvm` form the
  native↔JVM IPC bridge. **Live correction (2026-12-22):** `/store` and
  `/system` are backed by mmc1 (`/dev/mmc1`, native `/media/mmc`) and mmc2
  (`/dev/mmc2`, native `/sys/media/mmc`) and are reachable through the safe
  temporary mount alias documented in `FINDINGS_2026-12-22.md`.
- **KGSL kernel-handler review:** `astra_out_js/KGSL_KERNEL_HANDLER_REVIEW.md`
  (Claude/Codex) confirms the `driver_enter`/`getproperty` argument layouts,
  says `property_type` is used arithmetically (exact sizes matter), and
  recommends `driver_enter -> device_start(0x91000001,0) ->
  getproperty(0x91000001, prop=1, size=0x18)` one call at a time.
- **KGSL on-device tests:** `/dev/graphics/driver` open + read-only mmap
  succeeds (zeroed page); `driver_enter` (ioctl 1) returns
  `hobj=[0x22,0,0x91000001,0x91000002,0]`. Probing prop IDs 0..15 with
  size `0x20` caused reboots; exact-size single calls with `device_start`
  are the next planned test.
- **`/proc`:** only `fs` (empty dir), `memstat`, `meminfo`; both readable.
- **OS image at `0x40000000` / policy globals are NOT mapped** in the
  browser process (raw shellcode read faults).

### Hard safety boundaries (do not repeat)

- `open("/services/*")` (even flags `3`, close-only) **shuts the phone down**.
- `stat` / open on `/media/*` mount names **shuts the phone down**.
- `readdir` on `/dev/system` / device nodes **freezes the phone**.
- `/dev/system/...`, `/dev/root/...` child paths and relative `..`/`store`/
  `system` paths do not resolve.

## Recent operational notes

- On 2026-12-20 a restore script mis-step replayed a 1098 flash capture over
  the device (erasing OS image blocks `0x179..0x48B` and writing 1098 blocks
  up to ~`0x1ED`). Full stock 342 restore via LDR wrote all 787 blocks with
  C0 commits (DC verification timed out on USB; device showed Error 507).
  Recovered cleanly with stock chevka autoloader on P5Q; device now boots
  stock 342 and DFTP works.
- HTTP test server used for on-device browser testing:
  `python3 -m http.server 8080 --bind 0.0.0.0` serving the `astra_out_js`
  test pages; phone fetched at `192.168.1.73:8080`.
- `DFTP /SDCard/` returns `500 error-details: 1003` when no SD card is
  mounted; `/store/` works.

## Key docs map

- `STATUS.md` — this file (current snapshot).
- `HANDOFF.md` — current handoff (updated 2026-12-22).
- `FINDINGS_2026-12-22.md` — latest findings (kernel code execution, safe
  `/store` alias, device/VFS/FAT structure map).
- `astra_out_js/KERNEL_RW_ROOT_PROGRESS.md` — live kernel/VFS addresses and
  remaining persistence questions.
- `FINDINGS_2026-12-20.md` — browser UAF hardware confirmation, dates,
  1098 comparison, recovery incident.
- `FINDINGS_2026-12-21.md` — full native ARM code-execution chain on stock
  342.
- `FINDINGS_2026-12-19.md`, `FINDINGS_2026-12-17.md`,
  `FINDINGS_2026-12-16.md` — chronological research logs.
- `astra_out_js/JS_SORT_REVIEW.md` — JSC sort vulnerability static review.
- `astra_out/` — Astra static-analysis deliverables (SFI metadata map, DC
  oracle notes, factory image map).
- `CONCLUSIONS_2026-12-18.md` — earlier verified conclusions (see STATUS.md
  for superseding updates).
- `COORD.md` — historical multi-agent bus (archive; not maintained going
  forward).
- `NOTES.md` — long chronological technical notes.
