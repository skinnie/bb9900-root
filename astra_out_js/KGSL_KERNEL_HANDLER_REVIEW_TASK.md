# Read-only offline review — KGSL kernel-side ioctl handler and property semantics

Date: 2026-12-21
Project root: `bb9900hack`

Scope: **Read-only offline static analysis.** Do not access USB devices,
the network, or run anything on the phone. Do not modify files outside
`astra_out_js/`. Use neutral wording: "interface audit", "argument
validation", "compatibility review". No exploit construction or
weaponization.

## Inputs

- `chevka_extract/chevka_payload.bin` (stock 9900 7.1.0.342)
- `sfi_extract/OlympiaWebKit.elf` / `/tmp/opencode/elf342/mod1.elf` (OWK)
- `/tmp/opencode/elf342/mod3.elf` (EGL/KGSL)
- Prior report: `astra_out_js/KGSL_FILEMAP_REVIEW.md`
- Prior VFS/NVS report: `astra_out_js/NATIVE_VFS_NVS_REVIEW.md`

## Verified user-mode wrapper findings (already checked)

- `/dev/graphics/driver` opens successfully from the browser process.
- Read-only mmap returns a zeroed page; `ioctl` syscall `0x45` works.
- `ioctl` command 1 (`driver_enter`) with a 0x20-byte argument buffer returns
  success (ioctl return 0) and fills a 20-byte `hobj` output:
  - `hobj = [0x22, 0x00000000, 0x91000001, 0x91000002, 0x00000000]`
- In mod3, global KGSL state at VA `0x378928` stores the 20-byte `hobj`
  output at `+0x04` and a handle array at `+0x08` containing
  `[0x00000000, 0x91000001, 0x91000002, 0x00000000]` (index 0..3).
  Function `0x11a780` checks `index < 4`, loads `handle = handles[index]`,
  calls `device_start` then `getproperty`.
- Real `getproperty` call sites in mod3/OWK use these exact property IDs/sizes:
  - property 1, size `0x18` (OWK `0x1af340` -> wrapper `0x1a6bd0`)
  - property 2, size `0xc` (mod3 `0x11a790` -> wrapper `0x118090`)
  - property 5, size `0xc` (mod3 `0x11a944` -> wrapper `0x118090`)
  - property 7, size `8` (mod3 `0x11ad84` -> wrapper `0x118090`)
- Empirical test with a loop calling property IDs 0..15 all with requested
  size `0x20` caused the phone to reboot shortly after the shellcode returned
  or during the ioctl sequence. We do **not** yet have a clean result for a
  single property call with the correct size.

## Questions

1. **Locate the kernel-side KGSL ioctl handler** in
   `chevka_extract/chevka_payload.bin`. KGSL driver strings are around file
   offset `0x2daa400` (e.g., "Unrecognized dev property %u in call to
   kgsl_device_3d_getproperty()" at `0x2daa57e`, `kgsl_postmortem_dump`,
   command-stream strings). Determine how file offsets in that region map to
   runtime VAs and locate the command dispatch function for ioctl commands
   1..45.
2. **Reconstruct the exact kernel-side argument layout and validation** for:
   - command 1 (`driver_enter`)
   - command 2 (`driver_exit`)
   - command 6 (`getproperty`)
   - command 8 (`regread`)
   - command 9 (`regwrite`)
   Confirm whether our observed argument buffer layout matches:
   - `driver_enter`: `[+0x00]=token (read from address 0x1000 in user
     wrapper)`, `[+0x04]=input`, output at `[+0x08..+0x1b]`, result at
     `[+0x1c]`.
   - `getproperty`: `[+0x00]=handle`, `[+0x04]=property type`,
     `[+0x08..+0x1e7]=output data`, `[+0x1e8]=requested size`,
     `[+0x1ec]=result/status`, total ioctl arg size `0x1f0`.
3. **Property handler validation:** For property IDs 1, 2, 5, 7 (and any
   other valid IDs visible in the kernel code), document expected size,
   output structure layout, and whether the handler checks the requested
   size before copying. Identify whether passing a wrong size (e.g., `0x20`
   for all properties) or an invalid property ID could corrupt kernel memory
   or fault.
4. **Handle validation:** Document whether the kernel checks the handle value
   (`0x91000001`, `0x91000002`, or 0) against the process/driver state, and
   what happens on invalid handles. Clarify whether `0x91000001` is the 3D
   device handle and `0x91000002` the 2DVG handle.
5. **Safe next-call recommendation:** State whether a single `getproperty`
   call with handle `0x91000001`, property 1, requested size `0x18` is
   expected to be safe from kernel memory corruption, and list any additional
   preconditions (e.g., whether `device_start` must be called first).

Deliverable: `astra_out_js/KGSL_KERNEL_HANDLER_REVIEW.md` with exact
payload offsets/VAs, disassembly/call-site evidence, argument struct layouts,
size validation details, and a short reachable/restricted summary. If
evidence cannot be located, say so explicitly.
