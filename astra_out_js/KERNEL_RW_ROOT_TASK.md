# Read-only offline review — root/persistence targets with runtime arbitrary R/W

Date: 2026-12-22
Project root: `bb9900hack`

Scope: **Read-only offline static analysis.** Do not access USB devices,
the network, or run anything on the phone. Do not modify files outside
`astra_out_js/`. Use neutral wording: "interface audit", "memory layout
review", "compatibility review". This is security research on the owner's
disposable device.

## What is already confirmed on hardware

- Browser-process native code execution works via the Array.sort UAF.
- We can call **OWK production KGSL wrappers** directly from shellcode:
  - `driver_enter` at `0x1a69ec` (Thumb)
  - `device_start` at `0x1a6ad2` (Thumb)
  - `device_getproperty` at `0x1a6bd0` (Thumb)
  - `sharedmem_alloc` at `0x1a7400` (Thumb)
  - `sharedmem_read` at `0x1a77cc` (Thumb)
  - `sharedmem_write` at `0x1a7850` (Thumb)
- `driver_enter` returns the real process token and handles:
  - `hobj = [0x8143, 0, 0x91000001, 0x91000002, 0]`
- `getproperty` on handle `0x91000001`:
  - prop 1, size `0x18`: `[1, 0x00010002, 0, 0, 0, 0x00040000]`
  - prop 2, size `0xc`: zeros
  - prop 5, size `0xc`: `[0x60881ff8, 0x14, 0xaaa2bfe0]` (values vary per run)
  - prop 7, size `8`: `ret=-1`
- `sharedmem_alloc(handle, flags=0, size=0x1000, memdesc)` returns a
  20-byte memdesc:
  - word0 = hostptr (e.g. `0x9814d000`)
  - word1 = physical address (e.g. `0x283da000`)
  - word2 = size (`0x1000`)
  - word3/4 = 0
- `sharedmem_read` / `sharedmem_write` use `memdesc.word0` as a host
  pointer and trust the user-supplied `memdesc.word2` size and the
  user-supplied `offset`:
  - Allocate two blocks A and B; forge A's memdesc with `word0=A.hostptr`,
    `word2=0xffffffff`, `offset = B.hostptr - A.hostptr`.
  - `sharedmem_read` returned B's marker data; `sharedmem_write` wrote
    marker data into B.
- Therefore we have **relative arbitrary read/write** in the runtime
  address space that contains the shared-memory hostptr and VFS/device
  data. This allows targeting any mapped address in that address space.
- `mmap` with a non-zero offset hung/rebooted the phone; do not use it.
- Native `open` on `/services/*` shuts the phone down; `/media/*` access
  shuts it down; `readdir` on `/dev/*` freezes it.
- Native `open("/dev/root", flags=0x81|1)` and `open("/dev/system", ...)`
  succeed, but `read()` returns `-1` even with full block-size reads
  (0x3000 / 0x2000) and after `open` only.

## Runtime memory observations

Using the arbitrary read primitive:

- Device-table-like data is mapped at runtime VA `0x4BE2BD54` etc.
- Dump at `0x4BE2BD54` (0x100 bytes):
  - `+0x00`: `/dev/root` entry:
    - type=1, flags=1, block_size=0x3000, classptr=0x4aefd341,
      path="/dev/root", followed by zeroed fields
  - next entry `/dev/system`:
    - type=2, flags=8, block_size=0x2000, classptr=0x4ae192bb,
      path="/dev/system", followed by zeroed fields
  - next entry `/dev/channel`:
    - type=3, flags=0x40, block_size=0x4000, classptr=0x4ae0fa13,
      path="/dev/channel", followed by zeros and fields
      `0x4be0a390, 4, 0x14`
  - next entry `/dev/tty`:
    - classptr=0x4ae3b0aa, path="/dev/tty", extra=0x4c6ec5f0
  - next entry `/dev/filemap`:
    - type=5, flags=1, block_size=0x4000, classptr=0x4ae3b025,
      path="/dev/filemap"
- The same initializer sequence as the runtime device table appears in
  `chevka_payload.bin` at file offset `0x310b1b8` (the runtime device
  table bytes match file offset `0x310b1b8` at runtime VA `0x4BE2BD00`,
  implying `VA = file_offset + 0x48D20B48` for that data segment).
- However, that linear mapping did **not** hold for other tested
  addresses:
  - Reading predicted VA `0x49D4C920` (file offset `0x102bdd8`) returned
    different code words (`0f00f1ba, 2101d011, ...`), not the expected
    `0x4605b5f8, 0x4617460c, ...`.
  - Reading predicted VA `0x4B1001EE` (file offset `0x23df6a6`, expected
    string `"/dev/root"`) returned zeros.
- Reading `0x4BE0A390` returned a struct of code-like pointers:
  `0x49dab771, 0x49daba7d, 0x49dab985, 0x49dab8d1, 0, 0, 0, 0,
   0x49daba33, 0, 0, 0x12, 0, 0xeea, 0x3ba1, 0x7a2`
- Reading forged `memdesc.word0` directly to non-allocated addresses
  (`0x104f2f58`, `0x4be2bdd8`, `0x60881ff8`, `0xaaa2bfe0`) returned zeros;
  the offset primitive with a valid hostptr is what works.

## Questions

1. **Identify the runtime image/address space and section mapping.**
   - The runtime device table matches payload data at file offset
     `0x310b1b8`, but code/string offsets did not map with the same base.
     Determine whether the payload is a multi-image/flat NAND image and
     identify which payload sections map where at runtime.
   - Explain why `0x49D4C920` returned real code words but not file offset
     `0x102bdd8` expected bytes; find the mapping for code and data.
2. **Device table / class-pointer semantics.**
   - In the runtime `/dev/root`, `/dev/system`, `/dev/channel`, `/dev/tty`,
     `/dev/filemap` entries, the class pointers are:
     `0x4aefd341`, `0x4ae192bb`, `0x4ae0fa13`, `0x4ae3b0aa`, `0x4ae3b025`.
     Determine whether these are function pointers, class descriptor
     pointers, or something else, and what code/data they resolve to in
     the runtime address space.
   - Identify the handler fields (open/read/write/ioctl/mmap) and how they
     are reached from the device table.
3. **Root / sandbox escape targets.**
   - Given arbitrary R/W in this address space, identify concrete
     addresses/fields/function pointers to patch (or function bytes to
     modify) to achieve one of:
     (a) native open/read/write access to `/store` and `/system` (including
         persistent storage) from the browser process;
     (b) execution in the VFS/device server or a more privileged task;
     (c) reading/writing NVS or raw persistent storage.
   - Provide exact runtime VAs (and payload file offsets), expected
     structure layouts, patch bytes, preconditions, and risks.
4. **Task/credential or namespace structures.**
   - Locate any runtime task/process/namespace/credential structures for
     the browser task (token observed from address `0x1000` is `0x8143`
     in one run; handles include `0x91000001`/`0x91000002`).
   - State whether modifying a field can grant root or expand the native
     VFS namespace to `/store`/`/system`.
5. **Safe verification plan.**
   - Propose the smallest read-only test (target VA + expected bytes)
     that confirms the correct section mapping or target structure before
     any write is attempted.

Deliverable: `astra_out_js/KERNEL_RW_ROOT_REVIEW.md` with concrete
addresses/file offsets, structure layouts, patch recommendations, and
explicit uncertainty where runtime mappings cannot be resolved.
