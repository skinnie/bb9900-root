# Offline static-review follow-up — legacy JavaScript engine array ordering and runtime configuration flags

Date: 2026-12-19 23:50 UTC
Project root: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

## Scope and rules

Read-only offline code review of the local firmware extracts listed below.
Do not access USB devices, the network, or modify files outside your output
directory. This is a compatibility / reliability review of legacy code we own:
we want to understand array ordering with callback functions and document a
small runtime configuration object. Use neutral wording: "reentrancy",
"object lifetime", "garbage-collection reclamation", "policy object",
"initialization trace", "regression test". No exploit construction, no
weaponization, no in-device instructions. If a task cannot be completed
safely from the files, state the limitation.

Tools: `python3`, `capstone` (ARM), `pyelftools`. Write deliverables under:
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/`

---

## Task A — Legacy JavaScriptCore array ordering: callback reentrancy review

### Observation (from a photo of a device screen running a local HTML file)

A BlackBerry browser page loaded from a local SD-card HTML file displayed:

```
JSArray.sort reclamation oracle
Armed; entering sort().
sort returned; callback armed=true, a.length=4
UAF CORRUPTION OBSERVED in 1 reclaimed array(s):
0: [, , 1] (types object,number,number)
```

We want to know whether the JavaScriptCore build shipped in our 7.1.0.342
firmware has a similar object-lifetime / reentrancy weakness in
`Array.prototype.sort`, or whether it was already revised. This is static
compatibility review of the code we own.

### Inputs (exact files)

- `./sfi_extract/anon_sec3_elf` — 8,074,044 bytes, ELF32 ARM statically linked,
  stripped, 7 section headers. Contains JavaScriptCore strings
  (`/olympia/JavaScriptCore/wtf/...`, `r:/olympia/JavaScriptCore/runtime/JSArray.cpp`,
  RTTI names such as `N3JSC14ArrayPrototypeE`). Sections:
  - `RO` PROGBITS vaddr `0x00630000`, file off `0x34`, size `0x79fadc`, flags AX
  - `RW` PROGBITS vaddr `0x00dd0000`, file off `0x7a0034`, size `0xe82c`, flags WA
  - `ZI` NOBITS vaddr `0x00ddf000`, size `0x4218`
  - `.note.rim` NOTE at file `0x7af034`
  - VA-to-file in RO: `file = 0x34 + (va - 0x630000)`.
- `./sfi_extract/section3_raw.bin` — 16,964,416 bytes, raw section-3 blob
  containing this ELF.
- `./sfi_extract/OlympiaWebKit.elf` — 5,321,516 bytes, WebKit player layer.
- `./chevka_extract/chevka_payload.bin` — 288,895,600 bytes, full 342 payload;
  the ELF bytes appear around payload offset `0x105bd670`.

### Questions

1. Locate the `JSArray` / `ArrayPrototype` implementation in
   `anon_sec3_elf` (RTTI string `N3JSC14ArrayPrototypeE`; string paths include
   `r:/olympia/JavaScriptCore/runtime/JSArray.cpp`). Candidates already noted:
   ASCII `sort\0` at file `0x78da45` (VA `0xdbda11`) has one data reference at
   file `0x615834` (VA `0xc45800`); `ArrayPrototype` RTTI name at file
   `0x7030ed` (VA `0xd330b9`) is referenced once at file `0x6f902c`
   (VA `0xd28ff8`). Verify these and continue from them.
   - Identify the `Array.prototype.sort` entry point and its call chain.
   - Identify array element storage allocation, length updates, holes/sparse
     handling, and any temporary vector used during ordering.
   - Describe whether elements are referenced across user callback calls, and
     whether length or storage can change between comparison calls.
2. Reconstruct the ordering algorithm compiled in this build (e.g. merge sort
   with temporary vector vs in-place variant) and note how callback
   re-entry/mutation is handled.
3. State clearly one of:
   - the compiled 7.1.0.342 build shows the same weak object-lifetime handling
     (exact function VAs, file offsets, path to the vulnerable access), or
   - this build contains a guard/re-read that addresses it (show the
     bounds/length re-read or rooting code), or
   - static evidence is insufficient (state what would be needed).
4. Produce a minimal offline HTML/JS regression case
   `astra_out_js/sort_reentrancy_test.html` (no device access) that calls
   `Array.prototype.sort` with a comparator that mutates/re-enters the array
   (length 4, matching the observed output pattern), and prints progress and
   types to the page. Describe what output a fixed build should show versus a
   build that retains stale element references.
5. Provide a function map table: VA, file offset, estimated size, role, and
   evidence string/RTTI, plus `astra_out_js/js_sort_map.py` that prints it.

Deliverables: `astra_out_js/JS_SORT_REVIEW.md`, `astra_out_js/js_sort_map.py`,
`astra_out_js/sort_reentrancy_test.html` (if applicable).

---

## Task B — Runtime configuration object initialization trace

### Established facts (from static disassembly of `chevka_payload.bin`)

Payload-offset-to-VA mapping: `VA = 0x40000000 + payload_offset - 0xC`.
(Embedded ELF addresses in Task A use their own vaddr base.)

A small configuration getter exists at VA `0x401a45a8` (payload `0x1a45b4`):

```
401a45a8  movw r2,#0xff8c / movt r2,#0x479f     ; scratch word
401a45b4  movw r0,#0x86f3 / movt r0,#1
401a45bc  ldr  r1,[r2]                       ; save old scratch
401a45c0  str  r1,[sp]
401a45c4  str  r0,[r2]
401a45c8  movw r0,#0x390 / movt r0,#0x4780     ; r0 = 0x47800390
401a45d0  ldr  r0,[r0]                       ; -> configuration object pointer
401a45d4  ldrb r3,[r0,#0x70]
401a45d8  cmp  r3,#0
401a45dc  ldrbeq r0,[r0,#0x78]
401a45e0  movne r0,#1
401a45e4  str  r1,[r2]
401a45e8  add sp,#4
401a45ec  bx   lr
```

The getter returns 1 if `*(u8*)(obj+0x70) != 0`, else `*(u8*)(obj+0x78)`,
where `obj = *(u32*)0x47800390`.

Call site in the module-signature routine at VA `0x401ad42c`
(payload `0x1ad438`): at VA `0x401ad8ac` it calls `0x401a45a8`; when the
result is 0 it calls `0x401ad3e0` and stores that as the acceptance value.

Byte stores to these offsets were also observed:

- `VA 0x4019c89c`: `strb r0,[r1,#0x78]`, with `r1 = *(u32*)0x47800390`
  (function around `0x4019c890`)
- `VA 0x401a016c`: `strb r0,[r1,#0x70]` and `VA 0x401a01f8`:
  `strb r0,[r1,#0x78]` (function around `0x401a0120`)

### Questions

1. Find all code in `chevka_payload.bin` that sets the pointer `0x47800390`
   or writes bytes at `[obj+0x70]` / `[obj+0x78]`. Reconstruct the boot-time
   call order: who creates `obj`, what values are written, and from which
   source (compile-time constant, header field, NV record, file/config, or
   runtime state).
2. Identify the roles of the functions around `0x4019c890` and `0x401a0120`
   and their callers. Determine whether `obj+0x70` / `obj+0x78` derive from any
   persistent on-flash configuration (name the exact structure and offset),
   or only from build-time constants / runtime values computed in RAM.
3. If a persistent source exists, document the exact data structure read-only;
   if not, state that the values cannot be influenced through stored
   configuration and cite the evidence.
4. Deliver `astra_out_js/POLICY_FLAGS_TRACE.md` with a table of every writer
   site (VA, payload offset, instruction, value source), a short text
   call-flow diagram, and optionally `astra_out_js/policy_trace.py`.

Deliverable: `astra_out_js/POLICY_FLAGS_TRACE.md`.

---

## Output checklist

Under `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/`:
- `JS_SORT_REVIEW.md`
- `js_sort_map.py`
- `sort_reentrancy_test.html` (if Task A finds the behavior relevant)
- `POLICY_FLAGS_TRACE.md`
