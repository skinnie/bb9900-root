# Offline static-review tasks for parallel analysis

Date: 2026-12-20
Project root: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`

These are read-only offline code-review tasks on local firmware extracts we own.
Do not access USB devices or the network; do not modify files outside your output
directory. Use neutral terminology ("object lifetime", "allocation size class",
"reentrancy review", "compatibility"). Write results under `parallel_out/`.

Primary input: `sfi_extract/anon_sec3_elf` (8,074,044 B, ELF32 ARM, stripped).
Sections: RO vaddr `0x630000` file `0x34` size `0x79fadc`; RW vaddr `0xdd0000`
file `0x7a0034` size `0xe82c`; ZI vaddr `0xddf000`. VA->file in RO:
`file = 0x34 + (va - 0x630000)`.
Secondary inputs: `chevka_extract/chevka_payload.bin` (342 payload),
`firmware/UMTS/rim0x07001204.sfi` (1098; its JSC ELF starts at SFI file
offset `0x36c4634`), `astra_out_js/JS_SORT_REVIEW.md`.

## Task 1 — String object allocation and JSArray storage size classes

We are reviewing memory safety in the shipped Olympia JavaScriptCore
(`Array.prototype.sort` at VA `0x68650a`; review in
`astra_out_js/JS_SORT_REVIEW.md`). To interpret a regression test we need to
know how JavaScript string allocations compare with `ArrayStorage` allocations.

Questions:
1. In `anon_sec3_elf`, locate `JSArray` growth/allocation helpers and determine
   the exact `ArrayStorage` allocation request size (bytes) for a dense array
   built as: `var a=[]; for (var i=0;i<64;i++) a[i]=obj;` (i.e. the resulting
   `m_vectorLength` and `sizeof(ArrayStorage) + m_vectorLength*8`; note this
   build's JSArray fields appear as `+0x2c` vectorLength, `+0x34` storage).
2. Locate `StringImpl` construction/allocation paths (`String.fromCharCode`,
   `String.prototype.toUpperCase`, `toLowerCase`, `substring`/`slice`,
   `Array.prototype.join`, `StringBuilder`). For each, determine:
   - whether character data is inline in the `StringImpl` allocation or a
     separate allocation,
   - the allocation request size formula for a string of length L,
   - whether ASCII/Latin-1 input produces an 8-bit or 16-bit representation,
   - whether operations like `toUpperCase`/`toLowerCase` allocate a fresh
     flat string (and for which inputs they may return the original).
3. Identify a JavaScript-only way to create a flat string of chosen length L
   whose character buffer (or combined StringImpl allocation) has the same
   allocation size class as the 64-element `ArrayStorage` request. Report exact
   candidate L values and construction sequence, plus what bytes to put in the
   string so that the first 16 character bytes contain zeros at offsets 4..11.
4. Verify whether the 342 and 1098 JSC ELFs are identical in these allocation
   helpers (compare bytes/functions where practical).

Deliverable: `parallel_out/STRING_ALLOC_MAP.md` and a small script
`parallel_out/str_alloc_probe.py` that prints the relevant VAs, file offsets
and computed size formulas for a given L.

## Task 2 — Callback reentrancy review of JSArray operations

Goal: static robustness review of `JSArray` methods that invoke user callbacks
and may retain cached storage pointers.

Questions:
1. In `anon_sec3_elf`, identify the implementations of `Array.prototype.sort`
   (`0x68650a` dense path), and neighbouring JSArray methods (`shift`, `unshift`,
   `splice`, `reverse`, `push`, `pop`) and determine which cache `m_storage`
   (`JSArray+0x34`) or `m_vectorLength` across callbacks or potential allocation.
2. For `0x68650a`, list every use of the cached storage pointer after the first
   comparator call, distinguishing dense (`m_sparseValueMap == NULL`) and sparse
   paths (`0x6867e4`, `0x6867ec`, sparse reload at `0x686826`). Note any other
   memory-safety hazards visible statically (e.g., node-vector sizing across
   callbacks).
3. Document what a defensive fix would change in this function (e.g., reloading
   storage after callbacks, sorting from a temporary vector) and where the
   corresponding reload already exists in the sparse path.
4. Optional: enumerate other WebKit/Olympia functions in the ELF with the same
   "cache pointer, call out, use pointer" pattern if identifiable from strings
   and local data-flow.

Deliverable: `parallel_out/JSARRAY_REENTRANCY_REVIEW.md`.
