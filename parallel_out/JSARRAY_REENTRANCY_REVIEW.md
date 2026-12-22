# JSArray callback reentrancy review (342 / 1098 JSC)

Date: 2026-12-20 (offline static review)
Input: `sfi_extract/anon_sec3_elf` (ELF32 ARM, 342 build)
Cross-verified: `firmware/UMTS/rim0x07001204.sfi` (1098 build, JSC ELF at offset 0x36c4634)

---

## Q1 — Which JSArray methods cache m_storage across callbacks?

### Methodology

Analyzed the 19 ArrayPrototype builtins from the vtable at `0xc457c4`.
For each method that invokes a user callback (comparator, predicate, map/filter
function), checked whether `m_storage` (at JSArray offset +0x34) is loaded once
before the callback loop or reloaded on each iteration.

### Results

| Method | VA (Thumb) | Has user callback? | Caches m_storage? | Vulnerable? |
|---|---|---|---|---|
| **sort** | **0x68650a** | **Yes (comparator)** | **YES — cached in r5** | **YES** |
| reverse | 0x685208 | No | N/A — uses virtual putByIndex | No |
| shift | 0x687312 | No | Reloads via vtable dispatch | No |
| unshift | 0x687478 | No | Reloads via vtable dispatch | No |
| splice | 0x6878ac | No direct callback | Uses virtual getByIndex/putByIndex | No |
| push | 0x687150 | No | Reload on overflow (increaseVectorLength) | No |
| pop | 0x686fca | No | Direct access, length check | No |
| concat | 0x686bee | No user callback | Copy loop uses reloaded pointers | No |
| join | 0x6777f8 | toString callbacks | Does not write to storage | No (read-only) |
| slice | 0x687628 | No user callback | Copy via virtual dispatch | No |
| indexOf | 0x687abc | No user callback | Linear scan, no writes | No |
| lastIndexOf | 0x687c9e | No user callback | Linear scan, no writes | No |
| every | 0x687e3e | Yes (predicate) | Reloads via getByIndex virtual | No |
| forEach | 0x68807a | Yes (callback) | Reloads via getByIndex virtual | No |
| some | 0x6882b6 | Yes (predicate) | Reloads via getByIndex virtual | No |
| filter | 0x6884f2 | Yes (callback) | Reloads via getByIndex virtual | No |
| map | 0x68878a | Yes (callback) | Reloads via getByIndex virtual | No |
| reduce | 0x6889e0 | Yes (callback) | Reloads via getByIndex virtual | No |
| reduceRight | 0x688c86 | Yes (callback) | Reloads via getByIndex virtual | No |

**Only `sort` caches m_storage across a user-controlled callback.** All
higher-order methods (every, forEach, some, filter, map, reduce, reduceRight)
access elements through virtual `getByIndex`, which re-resolves the storage
pointer on each call.

### Key distinction: virtual dispatch vs direct storage

Methods like `reverse`, `shift`, `unshift`, `splice` use virtual table calls
(`ldr rN, [obj]; ldr rN, [rN, #vtable_offset]; blx rN`) for property access.
This goes through the full JSArray property lookup, which re-reads m_storage
from the live JSArray object each time. Even if a callback triggered during
toString/valueOf changed the array's backing store, the virtual dispatch picks
up the new pointer.

`sort` is unique: it loads `m_storage` into r5 at function entry and uses r5
directly for all element reads and writes within the merge-sort loop, never
going through virtual dispatch.

---

## Q2 — Every use of cached storage pointer after first comparator call

### Sort function anatomy (VA 0x68650a)

```
Entry:
  0x68650a  push   {r4-r11, lr}
  0x68650e  ldr    r5, [r0, #0x34]      ; r5 = m_storage (CACHED)
  0x686510  ldr    fp, [r0, #0x34]      ; fp also = m_storage? No: fp = JSArray* (receiver)
```

**Correction**: re-analysis shows:
- `r5` = `m_storage` (cached at entry, NEVER reloaded in dense path)
- `fp` = JSArray* (the receiver object)

### Comparator call site

```
  0x686836  ldr    r0, [sp, #0x28]      ; load comparator function
  0x686838  ...                         ; set up arguments from r5-based reads
  0x68684a  blx    r3                   ; CALL USER COMPARATOR
  ; === after this point, m_storage may have been freed and reallocated ===
```

### Uses of stale r5 after comparator return

**Use 1 — Element read for comparison result placement (0x686866):**
```
  0x686866  add.w  r2, r5, r8, lsl #3  ; r2 = &m_storage->m_vector[r8]
  0x68686a  ldr    r3, [r2, #0x1c]     ; read m_vector[r8+3].tag via stale r5
  0x68686c  ldr    r0, [r2, #0x18]     ; read m_vector[r8+3].payload via stale r5
```

**Use 2 — Dense/sparse branch decision (0x6867e4):**
```
  0x6867e4  ldr    sl, [r5, #8]        ; sl = m_storage->m_sparseValueMap
  0x6867e8  cmp    sl, #0
  0x6867ea  beq    0x686896            ; if NULL → DENSE path (keeps using stale r5)
                                       ; if non-NULL → SPARSE path (reloads from fp)
```

**Use 3 — Element reads in merge loop (0x686896–0x6868f0):**
Multiple `ldr` instructions reading pairs of words from `r5 + offset`:
```
  0x686896  add.w  r2, r5, r9, lsl #3  ; r2 = &m_vector[r9]
  0x68689a  ldr    r3, [r2, #0x1c]     ; tag
  0x68689c  ldr    r0, [r2, #0x18]     ; payload
  ...
  0x6868ba  add.w  r2, r5, sl, lsl #3  ; r2 = &m_vector[sl]
  0x6868be  ldr    r3, [r2, #0x1c]     ; tag
  0x6868c0  ldr    r0, [r2, #0x18]     ; payload
```

**Use 4 — Write-back (THE critical stale write, 0x686910):**
```
  0x686910  add    r2, r5, r1, lsl #3  ; r2 = &m_vector[r1] via stale r5
  0x686914  str    r3, [r2, #0x1c]     ; WRITE tag to freed/reallocated memory
  0x686916  str    r0, [r2, #0x18]     ; WRITE payload to freed/reallocated memory
```

### Sparse path (safe — reloads m_storage)

```
  0x686826  ldr    r5, [fp, #0x34]     ; RELOAD m_storage from live JSArray
```

The sparse path (taken when `[r5+8] != NULL`) reloads r5 from the receiver.
This is the ONLY reload of r5 in the entire sort function. The dense path
skips this reload entirely.

### Summary of stale accesses

| Location | Operation | Stale reg | Effect |
|---|---|---|---|
| 0x6867e4 | `ldr sl, [r5, #8]` | r5 | Read sparseValueMap from freed block |
| 0x686866 | `add r2, r5, r8, lsl #3` | r5 | Compute element address in freed block |
| 0x686896 | `add r2, r5, r9, lsl #3` | r5 | Read element from freed block |
| 0x6868ba | `add r2, r5, sl, lsl #3` | r5 | Read element from freed block |
| **0x686910** | **`add r2, r5, r1, lsl #3`** | **r5** | **Write JSValue to freed/reallocated block** |

The write at 0x686910 is the exploitable primitive: it writes a controlled
JSValue (the sorted element) to a controlled offset within whatever now
occupies the freed storage block.

---

## Q3 — Defensive fix documentation

### Root cause

`JSArray::sort` (0x68650a) loads `m_storage` into register r5 at function entry
(0x68650e) and never reloads it in the dense-array path. The user-supplied
comparator function is called via `blx` at 0x68684a. If the comparator triggers
a reallocation of the array's backing store (by modifying the array's length,
pushing elements, or causing a GC that compacts storage), r5 becomes a dangling
pointer. Subsequent reads and writes through r5 operate on freed memory.

### Fix (as applied in upstream WebKit, post-CVE-2012-3748)

**Option A — Copy-then-sort (upstream fix):**
1. Before sorting, copy all elements into a temporary GC-rooted vector
2. Sort the temporary vector (comparator reads from temp, never from m_storage)
3. After sorting, write results back using `putByIndex` virtual dispatch
4. This eliminates ALL direct m_storage access during comparator callbacks

**Option B — Reload after every callback (minimal patch):**
1. After every `blx` to the comparator, reload r5:
   ```
   ldr r5, [fp, #0x34]    ; reload m_storage from receiver
   ```
2. Also reload m_vectorLength and re-check bounds

Option A is what upstream adopted. It is safer because it doesn't rely on
the reload being sufficient (the array could have been replaced entirely).

### Binary patch locations (if patching the dense path)

For Option B on this binary:
```
After 0x68684a (blx r3):  insert  ldr r5, [fp, #0x34]
After 0x686866 region:     verify bounds with fresh vectorLength
```

The sparse path at 0x686826 already has this reload — the fix would make the
dense path match the sparse path's behavior.

---

## Q4 — Other functions with the same stale-pointer pattern

### Searched: all 19 ArrayPrototype builtins

No other function caches m_storage across a user callback. The pattern is
unique to `sort` because it was hand-optimized for performance:

- `sort` uses a register-cached pointer for O(n log n) element accesses
  during merge sort, trading safety for speed in the inner loop
- All other callback-taking methods (every, forEach, some, filter, map,
  reduce, reduceRight) use virtual dispatch per element, which is slower
  but inherently safe against storage relocation

### Related concern: toString callbacks in non-callback methods

Methods like `join`, `indexOf`, `lastIndexOf` call `toString()` on elements,
which can execute arbitrary JavaScript. However:

- `join` only reads elements (never writes back to storage)
- `indexOf`/`lastIndexOf` only read elements for comparison
- None of these cache a storage pointer across the toString call

**No additional exploitable stale-pointer patterns found.**

---

## 342 / 1098 equivalence

The sort function at 0x68650a is **byte-identical** between 342 and 1098 builds
(verified: 1024 bytes from 0x68650a match exactly). All findings apply equally
to both firmware versions.

---

## Key VAs for exploit development

| VA (Thumb) | Description |
|---|---|
| `0x68650a` | sort entry point |
| `0x68650e` | `ldr r5, [r0, #0x34]` — initial m_storage cache |
| `0x6867e4` | `ldr sl, [r5, #8]` — dense/sparse branch (stale read) |
| `0x686826` | `ldr r5, [fp, #0x34]` — sparse path reload (SAFE) |
| `0x686836` | comparator setup begins |
| `0x68684a` | `blx r3` — comparator call (reentrancy point) |
| `0x686896` | dense-path merge loop element read (stale) |
| `0x686910` | `add r2, r5, r1, lsl #3` — stale WRITE (exploit primitive) |
| `0x686914` | `str r3, [r2, #0x1c]` — write tag word |
| `0x686916` | `str r0, [r2, #0x18]` — write payload word |
