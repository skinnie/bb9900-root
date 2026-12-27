# JavaScriptCore `Array.prototype.sort` — comparator reentrancy review (342 build)

Date: 2026-12-20 (offline static review)
Input: `sfi_extract/anon_sec3_elf` (ELF32 ARM, 8,074,044 B, statically linked, stripped).
Sections: `RO` vaddr `0x630000` file off `0x34` size `0x79fadc`; `RW` vaddr `0xdd0000`
file off `0x7a0034` size `0xe82c`; `ZI` vaddr `0xddf000`. VA→file in RO:
`file = 0x34 + (va - 0x630000)`.
This ELF is embedded in the 342 payload around payload offset `0x105bd670`.

## Result

The 7.1.0.342 JavaScriptCore build contains the pre-fix `JSArray::sort`
implementation that caches the array's `ArrayStorage*` pointer before invoking
the user comparator and keeps using that cached pointer for dense arrays after
the comparator has run. Growing the array inside the comparator reallocates and
frees the old `ArrayStorage`; the subsequent element collection and write-back
use the freed pointer. The sparse-array path re-reads `m_storage`, the dense
path does not. This is the same code shape as WebKit CVE-2012-3748
(`JSArray.cpp` r88503-era `JSArray::sort`) and the "forever-day" described for
the 2010/2011 WebKit in BBOS 6 devices.

Firmware build date embedded in the payload: Mar 10 2012 (`payload 0x180`).
CVE-2012-3748 was fixed in later 2012 WebKit, after this build.

## How `Array.prototype.sort` is wired

- `ArrayPrototype` builtin method table in RO at VA `0xc457c0` (entries 0x14
  bytes: `{name_ptr, 0x14, code_ptr, attr, 0}`). Entries: reverse, shift,
  slice, **sort**, splice, unshift, every, forEach, some, indexOf, ...
- `sort` entry: VA `0xc45800` name `"sort"` (VA `0xdbda11`), code pointer
  `0x006782e5` (Thumb, i.e. function starts `0x6782e4`), attr `1`.
- `0x6782e4` (Thumb builtin dispatcher):
  - checks `this` is a JSArray (vtable/classInfo compare with `0xc45dc8`),
  - `sl = 0` → calls `0x686100` (default sort, no comparator),
  - one comparator argument (or 2-arg fallback) → calls `0x68650a`,
  - `sl == 2` fast precheck path → `0x686a2e`, which can also fall through to
    `0x68650a`,
  - non-JSArray receivers go through the generic JS-semantics path at `0x6783ae`
    (uses generic get/put and `0x67aac8` call helper; no cached storage).
- `0x68650a` is the `JSArray::sort` implementation with comparator (Thumb).

## Vulnerable data flow in `0x68650a`

`this` arrives in `r0` (saved in `fp`), comparator/exec state in `r8`.

1. **Cache storage before any JavaScript runs**
   - `0x68650e: ldr r5, [r0, #0x34]`  → `r5 = JSArray::m_storage` (cached)
   - `0x68651a: ldr r1, [r5]`         → `r1 = storage->m_length`
   - `0x68651e: cmp r1, 0x80000000`   → reject if length > 0x80000000
   - `0x686522: ldr r4, [fp, #0x2c]`  → `m_vectorLength`
   - `0x68652a-0x686530`              → `r6 = min(m_length, m_vectorLength)`
   - `0x686532-0x68653a`              → `r7 = r6 + (m_sparseValueMap ? map->size : 0)`
2. **Element collection loop invokes the comparator**
   - `0x686768` region: for `r4 = 0 .. r6-1`:
     - `0x686770-0x686776: ldr r1,[r5 + r4*8 + 0x18]; ldr r0,[...+0x1c]`
       reads element (payload + tag) from the **cached** `r5` storage vector.
     - `0x686788-0x686798`: stores `{payload, tag}` into tree node array at
       `sp+0xfc` (16-byte nodes) and calls `0xbdef7c` (tree insert), which
       calls back into the JavaScript comparator.
   - The comparator may call `arr[512] = x`, `arr.shift()`, `arr.splice()`, etc.
     Growing the array reallocates storage via `increaseVectorLength` and frees
     the old `ArrayStorage` block. `r5` is not reloaded in the dense path.
3. **Dense vs sparse branch after the comparator has run**
   - `0x6867e4: ldr sl, [r5, #8]` (reads `m_sparseValueMap` from cached storage)
   - `0x6867ec: beq 0x686896` → if NULL (**dense**): skip reload, keep stale `r5`.
   - Sparse path (`sl != 0`) does `0x686826: ldr r5, [fp, #0x34]` — reloads
     `m_storage` from the live JSArray. That path is therefore safe; the dense
     path is the vulnerable one.
4. **Dense write-back into the stale pointer (`r5`)**
   - Real values: `0x6868f0-0x6869ac`; the write itself is
     `0x686910: add r2, r5, r1, lsl #3`
     `0x686918: str r3, [r2, #0x1c]` (tag)
     `0x68691a: str r0, [r2, #0x18]` (payload)
     for `r1 = 0 .. numDefined-1`.
   - Undefined fill: `0x6869b2-0x6869c4`, writes payload 0 and tag
     `mvn r1,#5` = `0xfffffffa`.
   - Hole fill: `0x6869cc-0x6869de`, writes payload 0 and tag
     `mvn r2,#6` = `0xfffffff9`.
   - `0x6869e0: str r7, [r5, #4]` sets `m_numValuesInVector` on the stale storage.
   - Number of write-back slots is `r6 = min(m_length, m_vectorLength)` captured
     before the comparator ran, so the writes stay within the freed block's
     original vector bounds (no linear overflow; a bounded stale write).

## Observed structure layout in this build

`JSArray` (a JSCell):
- `+0x2c` `m_vectorLength` (used at `0x686522`, `0x6867f4`)
- `+0x34` `m_storage` (used at `0x68650e`, `0x686826`)

`ArrayStorage` (fastMalloc'd):
- `+0x00` `m_length`
- `+0x04` `m_numValuesInVector`
- `+0x08` `m_sparseValueMap` (NULL = dense)
- `+0x18` inline `m_vector[0]` payload; `+0x1c` tag (8 bytes per JSValue)
- (`0x686770`: reads `[r5 + i*8 + 0x18]` / `[+0x1c]`)

## Relevant helper VAs

| VA (Thumb) | file off | role |
|---|---|---|
| `0xc457c0` | `0x6157f4` | ArrayPrototype builtin table; sort entry at `0xc45800` |
| `0x6782e4` | `0x48318` | `Array.prototype.sort` builtin dispatcher |
| `0x686100` | `0x4a134` | JSArray sort, zero-argument/default path |
| `0x68650a` | `0x4a53e` | JSArray sort with comparator — vulnerable dense path |
| `0x686a2e` | `0x4aa62` | sort arg-count precheck path, can tail-call `0x68650a` |
| `0xbdef7c` | `0xa3db0` | tree insert; invokes comparator callback |
| `0xb7998e` | `0xb14c2` | tree cleanup/iterator helper |

## Regression check

`astra_out_js/sort_reentrancy_test.html` is a self-contained local page for the
device browser. It prints a control sort (comparator does not mutate the array)
and then a sort whose comparator grows the array via a far index on its first
call, followed by a simple read-back. On this build the expected observation is
either a browser daemon crash/restart (UAF read of freed storage) or, with
same-size-array grooming, cross-object values appearing in the groomed array.
A fixed build (later WebKit, or the sparse path only) completes both sorts
without crash and without cross-object values.

This is an offline regression/reliability test for the user's own device; no
network or persistence code is included.


## Firmware dates and 1098 comparison

- Chevka 342 build stamp: payload `0x180` = `Mar 10 2012` `17:44:15`.
- 1098 build stamp: SFI `0x170` = `Oct 21 2013` `12:57:02`.
- The embedded JSC ELF inside the 1098 SFI starts at SFI file offset
  `0x36c4634` (vaddr base `0x630000`, RO/exec file off `0x34`, size `0x7af000`;
  342 RO size is `0x79fadc`, delta `0xf524`).
- Despite the later date, 1098's `ArrayPrototype` table is structurally
  identical (`sort` entry VA `0xc45800` → `0x6782e5`) and the bytes of the
  sort builtin `0x6782e4`, the `JSArray::sort` implementation `0x68650a`, and
  tree insert `0xbdef7c` are **byte-identical** to 342. So 1098 did not
  backport the upstream WebKit fix; both OS 7.1 builds retain the vulnerable
  dense cached-storage path.

## Upstream reference

CVE-2012-3748 / WebKit bug 97603 (fixed in Safari 6.0.2 / iOS 6.0.1, Nov 2012).
Public analyses identify the same cached `ArrayStorage*` across comparator
callbacks in `JSArray::sort` (see scarybeast 2017 "Ode to the use-after-free",
pwn.dog 2026-07-25 Bold 9780 "forever-day", and exploit-db 28081). The fix
direction is to not rely on cached `m_storage` across JavaScript callbacks
(reload/revalidate after callbacks or sort from a temporary Vector copy).

## On-device confirmation (2026-12-20, stock 342)

Browser tests served over HTTP from X230 were run on the actual BB 9900
running stock 7.1.0.342:

- **Control page** (sort with no mutation): completed normally.
- **Simple grow trigger** (`arr[512]=2000000` in first comparator, no
  reclaim): `SORT_RETURNED calls=342 len=513` -> `DONE` (silent; freed block
  not reused).
- **Reclamation oracle** (`sort_reclaim_test.html`): inside comparator call 1,
  after `arr[512]=2000000`, sprayed 500 same-size arrays of `Math.PI`.
  Result: `CHANGED_VICTIMS=1 first=0`, `v[0]=PI`, `v[1]=PI`,
  `v[63]=1000001`. This confirms the controlled stale write into a separate
  live `ArrayStorage` on hardware.
- **Address-disclosure probe** (`sort_addrof_test.html`): prepared; uses
  object JSValues in the sort array and string targets for the freed block.
  Result pending/see `FINDINGS_2026-12-20.md`.

This also matches the reported BBOS 6.0.0.448 research result (address
disclosure of a native raw object; fakeobj/code exec not reached).

## On-device addrof primitive (2026-12-20 06:16Z)

`Array.join("")` over an array of NUL characters (`join0`, L=726) after the
sort array growth reclaims the freed `ArrayStorage` with a fresh `StringImpl`.
The sort survives (dense path because the fresh string's word at offset +8 is
zero) and writes the sort array's JSValues at freed block +0x18, which is
character index 12 of the inline string buffer (header 12 bytes). With a
marker object in the sort array, the string chars at indices 12..19 read:

```
96 00 e0 0a ff fe ff ff
```

= JSVALUE32_64 payload `0x0ae00096`, tag `0xfffffffe` (CellTag) → marker
object address `0x0ae00096`. This is a working **addrof** primitive on the
9900 342 build. Earlier `toUpperCase` inline strings crashed because their
offset +8 word was nonzero, triggering the sparse-map path; fresh join
strings have hash/flags zero there.


## Full chain to native ARM code execution (2026-12-21)

The exploit chain is complete on stock 342. In addition to the addrof and
`A_S` leak, a fake `SparseArrayValueMap` at `A_S` gives arbitrary read/write
through `B[15000]` -> `C.m_storage`. Named property access (`.zzz`) uses
JSArray vtable slot **`+0x58`** (`JSArray::getOwnPropertySlot`, `0x685393`);
slot `+0x5c` (`0x685187`) is `getOwnPropertySlotByIndex`.

A fake vtable at `A_S+0x20` with slot `+0x58` pointing to OWK callback gadget
`0x39de95` calls JSC `reprotectRegion` (`0x6542fd`) with `(r0=V, r1=size,
r2=nonzero)`. `reprotectRegion` rounds to 4 KB and calls syscall `0x3d` via
OWK `0x25e970` with `prot=5` (RX). The page becomes executable and the gadget
returns `false` to JSC. A second fake vtable on `C` then runs ARM shellcode
from `A_S+0x80`, which restores the original JSArray vtable, writes marker
`0x12345678` into `C[0]` backing storage (`C+0x38/+0x3c`), and returns cleanly
to JavaScript.

On-device proof (2026-12-21): `S16_GOT 305419896 type=number` and
`S16_SUCCESS`. Reproducer: `sort_codeexec_stage16.js` /
`sort_codeexec_stage16.html`. Full details and addresses:
`../FINDINGS_2026-12-21.md`.

---

## Correction / update (2026-12-27): 342 vs 1098 address remap

The "Firmware dates and 1098 comparison" section above understated the difference: the 1098 build
has the same vulnerable `JSArray::sort` source/bug, but function addresses are **shifted**, not
identical at the same VAs. Verified directly against both module ELFs
(`sfi_extract/anon_sec3_elf` = 1098 JSC, `sfi_extract/anon_sec3_elf_342` = 342 JSC,
`OlympiaWebKit.elf` = 1098 OWK, 342 OWK from `chevka_extract/chevka_payload.bin@0x10358528`):
- 342 `JSArray::sort` = `0x68648c`; 1098 = `0x68650a` (same cached-storage vulnerable path).
- 342 JSArray vtable = `0xd4b724`; 1098 = `0xd4cb68` (slots +0x58/+0x5c still 0x685393/0x685187).
- 342 OWK gadget `0x39de94`; 1098 `0x39ed14` (Thumb entries `0x39de95`/`0x39ed15`).
- 342 OWK mprotect stub `0x25e970`; 1098 `0x25f7f8`; JSC `reprotectRegion` remains at `0x6542fc`.
See `astra_out_js/1098_BROWSER_FEASIBILITY_2026-12-27.md` for the full comparison.
