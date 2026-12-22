# Read-only offline review — KGSL / filemap / channel native interfaces

Date: 2026-12-21
Project root: `bb9900hack`

Scope: **Read-only offline static analysis.** Do not access USB devices,
the network, or run anything on the phone. Do not modify files outside
`astra_out_js/`. Use neutral wording: "interface audit", "memory-mapping
permissions", "access checks", "compatibility review". No exploit
construction or weaponization.

## Context / inputs

- Firmware: `chevka_extract/chevka_payload.bin` (stock 9900 7.1.0.342)
- OWK: `sfi_extract/OlympiaWebKit.elf` (and `/tmp/opencode/elf342/mod1.elf`)
- Other modules: `/tmp/opencode/elf342/mod0.elf` (NFC),
  `/tmp/opencode/elf342/mod2.elf` (JSC), `/tmp/opencode/elf342/mod3.elf`
  (EGL/KGSL)
- Prior report: `astra_out_js/NATIVE_VFS_NVS_REVIEW.md` (OKL4/Nessus;
  `/dev/graphics/driver`, `/dev/filemap`, `/dev/channel`, `/sys/fifo`
  reachable; `/store` `/system` and NVS not native-reachable).
- Device tests confirmed the working POSIX-like syscall numbers:
  open `0x5f`, close `0x5a`, read `0x48`, write `0x4b`, stat `0x60`,
  lseek `0x47`, readdir `0x4d`, mprotect `0x3d`, mmap `0x77`.
  The syscall table in the prior report should be cross-checked against
  actual instruction bytes/trampolines where relevant.

## Questions

1. **KGSL `/dev/graphics/driver` interface**
   - Enumerate the KGSL ioctl wrappers in OWK/mod3 (`ioctl_kgsl_*`,
     `kdMmapRim`, `CUserIoctl` syscall `0x45`): request numbers, argument
     structs/offsets, and kernel-side handlers in `chevka_payload.bin`.
   - Document open flags, mmap (`0x77`) arguments/flags (`prot`, `flags`
     values including `0x1002`), and what memory is mapped (GPU shared
     memory, MMIO registers, physical pages).
   - Identify access checks (permissions/uid/task policy) and whether any
     user-mode accessible ioctl/mmap can read/write memory beyond the
     process or map physical/kernel memory. State clearly if none is found
     or if static evidence is insufficient.
2. **`/dev/filemap` interface**
   - Locate its handlers in the payload and document open/ioctl/mmap
     protocol, which files/objects it maps, and how paths are resolved.
   - Determine whether a normal process can use it to map files outside its
     own VFS view (for example persistent `/store`, `/system`, or raw
     partitions), with exact evidence.
3. **`/dev/channel` interface**
   - Document open/read/write protocol, message formats, and access checks.
   - Is it a general IPC primitive from a user process, and what services or
     kernel objects are reachable through it?
4. **Native ↔ JVM bridge**
   - From OWK/mod0/mod3 and payload code, document the FIFO naming pattern
     `/sys/fifo/bridge_%x_%x`, the open flags used for read/write ends and
     `/services/jvm`, the handshake/message framing (if recoverable), and
     which process creates/owns the bridge.
   - Identify the permission/trust boundary: can a normal native module
     connect to the existing JVM bridge without restarting/breaking it?
5. **Safe next-step summary**
   - Produce a table of interfaces: reachable from an ordinary native
     process, required flags, whether it can access persistent storage or
     kernel memory, and what is safe to probe on-device next.

Deliverable:
`astra_out_js/KGSL_FILEMAP_REVIEW.md` — include exact payload offsets/VAs,
OWK/mod VAs, ioctl request constants, struct layouts, access-check call
sites, and a concise reachable/restricted summary table. If evidence is
missing, say so explicitly rather than guessing.

Write only the report (and optional helper scripts) under `astra_out_js/`.
