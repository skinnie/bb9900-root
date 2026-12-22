# KGSL Kernel-Side Ioctl Handler and Property Semantics Review

Date: 2026-12-21
Firmware: BB 9900 OS 7.1.0.342 (`chevka_payload.bin`, 276 MB)
Scope: Read-only offline static analysis — interface audit, argument
validation, compatibility review. No exploit construction or weaponization.

---

## Q1 — Kernel-side KGSL ioctl handler: location, VA mapping, command dispatch

### Main ioctl dispatch function

| Item | Value |
|------|-------|
| Function entry | file/VA `0x104f2f58` |
| Prologue | `push.w {r4-fp,lr}; mov r4,r0; ldrb r0,[r0,#8]; sub sp,#0x24` |
| Region | Kernel ioctl shim, Thumb-2 |
| VA mapping | **VA = file offset** (confirmed: all BL targets in 0x104–0x106 range resolve within the same region) |

The function takes three arguments:
- `r0` → `r4`: ioctl context struct (persistent across calls)
- `r1` → `r6`: buffer stream object (vtable at `[r6]`)
- `r2` → `r5`: maximum remaining bytes

### Initialization check

```
0x104f2f5e: ldrb     r0, [r4, #8]       ; initialized flag
0x104f2f66: cbnz     r0, #0x104f2f7c    ; skip if already initialized
0x104f2f6a: bl       #0x104f2d7c        ; init function
```

On first call, `0x104f2d7c` allocates resources via the device struct at
`[r4+4]`. It reads configuration from device descriptor fields (offsets
`0x8c`–`0xb8`), allocates buffers via vtable calls at `[dev+0xa8]`, and
sets up per-channel processing tables. Returns 0 on failure, non-zero on
success.

### User data copy

```
0x104f2fae: add.w    r0, r4, #0x30c     ; dest = ctx+0x30c
0x104f2fb2: str      r0, [sp, #0x20]    ; save as "user_data_ptr"
0x104f2fca: ldr      r3, [sp, #0x20]    ; dest ptr
0x104f2fcc: ldrd     r1, r0, [sp, #0xc] ; stream position, available size
0x104f2fd0: bl       #0x104782ce        ; memcpy(dest, stream_data, min(avail, r5))
```

The VFS handler copies the user's ioctl argument buffer into a **fixed-size
region at `[r4+0x30c]`**. The copy length is bounded by `r5` (the max
remaining bytes from the VFS) and the stream's available data, whichever
is smaller. If the first read is insufficient (returns `0x80000000`
sentinel), the handler retries in a loop until all data is copied or the
stream is exhausted (0x104f2fdc–0x104f301a).

### Command dispatch

```
0x104f3032: ldr.w    r1, [r4, #0x33c]   ; command number
0x104f3036: cmp      r1, #0x10           ; boundary check
0x104f3038: bhs      #0x104f3136         ; commands >= 16 → secondary path
0x104f303a: tbh      [pc, r1, lsl #1]    ; primary dispatch table
```

**The command number at `[r4+0x33c]` is set by the VFS /dev/graphics/driver
handler before calling this function. It is NOT part of the user data
buffer.** This is a critical trust-boundary detail: the command number is
kernel-controlled.

### Primary TBH dispatch table (commands 0–15)

Table data at file `0x104f303e`, 16 halfword entries.
Target formula: `target = 0x104f303e + 2 × entry_value`.

| Cmd | Entry | Target VA | Identifier |
|-----|-------|-----------|------------|
| 0 | 0x0010 | `0x104f305e` | default (error/nop) |
| 1 | 0x0084 | `0x104f3146` | driver_enter |
| 2 | 0x00e4 | `0x104f3206` | driver_exit |
| 3 | 0x0162 | `0x104f3302` | device_start |
| 4 | 0x02a8 | `0x104f358e` | device_stop |
| 5 | 0x0345 | `0x104f36c8` | device_idle |
| 6 | 0x0449 | `0x104f38d0` | device_getproperty |
| 7 | 0x0449 | `0x104f38d0` | device_setproperty (SAME handler) |
| 8 | 0x0598 | `0x104f3bce` | device_regread |
| 9 | 0x05cc | `0x104f3c36` | device_regwrite |
| 10 | 0x05ff | `0x104f3c9c` | device_waitirq |
| 11 | 0x0697 | `0x104f3dec` | cmdstream_issueibcmds |
| 12 | 0x0716 | `0x104f3f0a` | cmdstream_readtimestamp |
| 13 | 0x07b5 | `0x104f4028` | cmdstream_freememontimestamp |
| 14 | 0x0886 | `0x104f414a` | cmdstream_waittimestampevent |
| 15 | 0x0929 | `0x104f4290` | cmdstream_writewindow |

**Commands 6 and 7 share the same handler** at `0x104f38d0`. The
distinction between get and set is handled internally based on the command
number stored at `[r4+0x33c]`.

### Secondary dispatch (commands ≥ 16)

```
0x104f3136: b        #0x104f3926         ; jump to extended handler
0x104f3926: b        #0x104f3db6         ; chain to state machine
0x104f3db6: b        #0x104f43a8         ; chain to processing loop
```

There is **no secondary per-command TBH table** for commands 16–45. All
extended commands follow the same state machine path, entering at
`0x104f3926`. The specific behavior for each extended command is determined
by descriptors in the device struct, not by separate handler functions.

### QC DRIVER region and string references

| Item | Value |
|------|-------|
| Code region | file `0x2d90000`–`0x2daa400` |
| String region | file `0x2daa400`–`0x2dab300` |
| Code VA mapping | **VA = file offset** (confirmed: 227/245 internal BL targets resolve within region) |
| String VA mapping | **Unresolvable** |

The QC DRIVER strings include critical error messages confirming property
validation logic exists:

```
0x2daa57e: "ERROR: Unrecognized dev property %u in call to
            kgsl_device_3d_getproperty().\n"
0x2daa45a: "<<QC DRIVER>> kgsl_device_3d_isr - page fault,
            ADDRESS_OUT_OF_RANGE : %d, AXI_ID: %d, "
0x2daa66e: "<<QC DRIVER>> kgsl_device_2dvg_isr - page fault,
            ADDRESS_OUT_OF_RANGE : %d, AXI_ID: %d, "
```

**The string references cannot be traced**: no literal pool entries, MOVW/MOVT
pairs, or ADR instructions referencing addresses in the string region were
found in either the QC driver code or the ioctl shim. The strings are likely
referenced through an indirect mechanism (vtable or callback table with
a different VA mapping for data) that static analysis cannot resolve without
the scatter-load descriptor. The function `kgsl_device_3d_getproperty()`
could not be located by string cross-reference.

---

## Q2 — Argument layout and validation for commands 1, 2, 6, 8, 9

All argument layouts below are confirmed from **mod3 user-space wrapper
disassembly** (VA base 0x2000, file = VA − 0x1FCC). The kernel copies the
same buffer into `[ctx+0x30c]` without reinterpretation.

### Command 1: driver_enter (mod3 VA `0x117eac`)

```
0x117ef6: movs     r2, #0x20          ; buffer size = 0x20 (32 bytes)
0x117f02: bl       #0xcbc7a           ; get_token() → r0
0x117f0a: movs     r1, #1             ; cmd = 1
0x117f10: str      r0, [sp, #0xc]     ; buf[+0x00] = token
0x117f16: str      r7, [sp, #0x10]    ; buf[+0x04] = arg0 (input)
0x117f18: str      r0, [sp, #0x28]    ; buf[+0x1c] = 0 (result init)
0x117f1c: bl       #0x13f368          ; dispatch(fd, cmd=1, buf, size=0x20)
; on success: memcpy(output, buf+0x08, 0x14)
0x117f22: movs     r2, #0x14          ; copy 20 bytes of output
```

**Buffer layout (0x20 bytes):**

| Offset | Size | Direction | Content |
|--------|------|-----------|---------|
| +0x00 | 4 | IN | Token (from `get_token()`) |
| +0x04 | 4 | IN | Input parameter |
| +0x08 | 20 | OUT | `hobj` output (5 × uint32) |
| +0x1c | 4 | OUT | Result/status |

**Kernel handler** at `0x104f3146`: runs a 4-step state machine (counter
at `[ctx+0x360]`, threshold `cmp r0, #4` at 0x104f3150). Each step calls
the data-processing function at `0x106ee8c0` with device descriptor at
offset `+0x4C`. The function reads from and modifies the user data buffer
in place. After 4 iterations, the handler indexes into the device's
internal table at `[dev+0xb4]` using computed table offsets.

The observed output `hobj = [0x22, 0x00, 0x91000001, 0x91000002, 0x00]`
is consistent with this architecture: the values are computed by the kernel
state machine, not loaded from constants.

### Command 2: driver_exit (mod3 VA `0x117f3e`)

```
0x117f54: movs     r2, #8             ; buffer size = 0x08
0x117f60: bl       #0xcbc7a           ; get_token() → r0
0x117f70: movs     r1, #2             ; cmd = 2
0x117f66: str      r0, [sp, #0xc]     ; buf[+0x00] = token
```

**Buffer layout (0x08 bytes):**

| Offset | Size | Direction | Content |
|--------|------|-----------|---------|
| +0x00 | 4 | IN | Token |
| +0x04 | 4 | OUT | Result/status |

### Command 6: getproperty (mod3 VA `0x118090`)

```
0x11809e: cmp.w    r3, #0x1e0         ; USER-SPACE size check: <= 480
0x1180b0: bls      #0x1180c0          ; pass → continue
0x1180b2: movw     r2, #0x1e0         ; fail → error log, return -1
0x1180ce: movw     r2, #0x1f0         ; total buffer = 0x1F0 (496 bytes)
0x1180d2: movs     r1, #0
0x1180d4: add      r0, sp, #0xc       ; local buffer
0x1180d8: bl       #0xcba38           ; memset(buf, 0, 0x1F0)
0x1180e4: movs     r1, #6             ; cmd = 6
0x1180ec: str.w    sb, [sp, #0x10]    ; buf[+0x04] = property_type
0x1180f0: str.w    r8, [sp, #0xc]     ; buf[+0x00] = handle
0x1180e2: str      r4, [sp, #0x1f4]   ; buf[+0x1e8] = requested_size
0x1180f6: str      r0, [sp, #0x1f8]   ; buf[+0x1ec] = 0 (result init)
0x1180fa: bl       #0x13f368          ; dispatch(fd, cmd=6, buf, size=0x1f0)
; on success: memcpy(output_ptr, buf+0x08, requested_size)
0x118104: add      r1, sp, #0x14      ; source = buf+0x08
0x118108: bl       #0xcba7a           ; memcpy(output, buf+0x08, size)
0x118100: ldr      r5, [sp, #0x1f8]   ; return result from buf[+0x1ec]
```

**Buffer layout (0x1F0 bytes):**

| Offset | Size | Direction | Content |
|--------|------|-----------|---------|
| +0x00 | 4 | IN | Handle |
| +0x04 | 4 | IN | Property type (ID) |
| +0x08 | 480 | OUT | Property data (up to 0x1E0 bytes) |
| +0x1E8 | 4 | IN | Requested size |
| +0x1EC | 4 | OUT | Result/status |

**User-space validation:**
- `requested_size > 0x1E0` → error return, no ioctl issued
- `output_buffer == NULL` → error return, no ioctl issued
- `fd == -1` → error return, no ioctl issued
- Buffer is zeroed with `memset(buf, 0, 0x1F0)` before populating fields

**Kernel handler** at `0x104f38d0`: branches to `0x104f397e` (main body).
Runs a multi-stage state machine with nested loops (outer counter at
`[ctx+0x354]`/`[ctx+0x37c]`, middle counter at `[ctx+0x35c]`/`[ctx+0x378]`,
inner counter at `[ctx+0x358]`/`[ctx+0x364]`). Each inner iteration calls
`0x106ee8c0` with device descriptor at offset `+0x48`. The descriptor at
`dev+0x48` consists of two halfwords (frequency counters) that the handler
updates after each call. See Q3 for property validation analysis.

### Command 7: setproperty (mod3 VA `0x11811e`)

Same buffer layout as command 6. The only differences:
- `movs r1, #7` (cmd = 7 instead of 6)
- Input data is copied INTO `buf+0x08` before the ioctl
  (`bl #0xcba7a ; memcpy(buf+0x08, input_data, size)`)
- After success, the result field at `buf+0x1ec` is read but no data is
  copied out

Shares the same kernel handler at `0x104f38d0` as command 6.

### Command 8: regread (mod3 VA `0x1181ae`)

```
0x1181d4: movs     r2, #0x10          ; buffer size = 0x10 (16 bytes)
0x1181ea: movs     r1, #8             ; cmd = 8
0x1181ec: str      r7, [sp, #0x10]    ; buf[+0x00] = handle
0x1181e2: str.w    r8, [sp, #0x14]    ; buf[+0x04] = reg_offset
; on success:
0x118202: ldreq    r0, [sp, #0x18]    ; value = buf[+0x08]
0x118204: streq    r0, [r4]           ; *output_ptr = value
0x118200: ldreq    r5, [sp, #0x1c]    ; result = buf[+0x0c]
```

**Buffer layout (0x10 bytes):**

| Offset | Size | Direction | Content |
|--------|------|-----------|---------|
| +0x00 | 4 | IN | Handle |
| +0x04 | 4 | IN | Register offset |
| +0x08 | 4 | OUT | Register value |
| +0x0c | 4 | OUT | Result/status |

### Command 9: regwrite (mod3 VA `0x118218`)

```
0x118236: movs     r2, #0x10          ; buffer size = 0x10 (16 bytes)
0x11824e: movs     r1, #9             ; cmd = 9
0x118250: str      r6, [sp, #0x10]    ; buf[+0x00] = handle
0x11824a: str      r7, [sp, #0x14]    ; buf[+0x04] = reg_offset
0x118244: str.w    r8, [sp, #0x18]    ; buf[+0x08] = value
```

**Buffer layout (0x10 bytes):**

| Offset | Size | Direction | Content |
|--------|------|-----------|---------|
| +0x00 | 4 | IN | Handle |
| +0x04 | 4 | IN | Register offset |
| +0x08 | 4 | IN | Value to write |
| +0x0c | 4 | OUT | Result/status |

---

## Q3 — Property handler validation

### Known property IDs and sizes (from user-space call sites)

| Property ID | Size | Source | Description (from KGSL convention) |
|-------------|------|--------|-------------------------------------|
| 1 | 0x18 | OWK `0x1af340` | DEVICE_INFO |
| 2 | 0x0c | mod3 `0x11a790` | DEVICE_SHADOW |
| 5 | 0x0c | mod3 `0x11a944` | MMU_ENABLE |
| 7 | 0x08 | mod3 `0x11ad84` | INTERRUPT_WAITS |

### Kernel-side property validation: architecture

The kernel KGSL ioctl handler does **not** implement a traditional
CMP/BEQ switch on property IDs. Instead, the getproperty handler at
`0x104f38d0` uses a **table-driven data-processing architecture**:

1. The user data buffer (handle, property_type, data area, size, result)
   is copied to `[ctx+0x30c]`.

2. The handler enters a multi-stage nested loop. The core processing
   function at `0x106ee8c0` is called repeatedly with:
   - `r0` = device descriptor pointer (`[ctx+4] + 0x48` for
     getproperty/setproperty)
   - `r1` = pointer to user data buffer at `[ctx+0x30c]`

3. The function at `0x106ee8c0` reads from and **modifies the user data
   in place**:

```
0x106ee8c0: push     {r4, r5, r6, lr}
0x106ee8c6: ldrh     r5, [r0]           ; desc.h0 (halfword 0)
0x106ee8cc: ldrh     r0, [r0, #2]       ; desc.h1 (halfword 1)
0x106ee8d0: ldr      r6, [r1, #4]       ; user_data[+0x04] = property_type
0x106ee8d2: adds     r2, r5, r0         ; index = h0 + h1
0x106ee8dc: ldr.w    r0, [r0, r2, lsl #2]  ; table1[index] @ 0x00499894
0x106ee8e0: ldrb     r2, [r3, r2]       ; table2[index] @ 0x00499c98
0x106ee8e2: umull    r0, r1, r6, r0     ; product = property_type × table1[idx]
0x106ee8e6: blx      #0x105ad4ec        ; 64-bit normalization
0x106ee8ea: ldr      r0, [r4]           ; user_data[+0x00] = handle
0x106ee8ec: muls     r5, r1, r5         ; threshold = result × h0
0x106ee8ee: cmp      r0, r5             ; compare handle vs threshold
0x106ee8f0: blo      #0x106ee8fe        ; below → branch 0
0x106ee8f2: subs     r0, r0, r5         ; update user_data[0] -= threshold
0x106ee8f4: subs     r5, r6, r5         ; update range
0x106ee8f8: strd     r0, r5, [r4]       ; write back to buffer
```

4. The function uses frequency tables at kernel VAs `0x00499894`
   (word table) and `0x00499c98` (byte table) to compute thresholds.
   These tables are in a different kernel text region (VA = file offset
   confirmed for the main kernel, but `0x004xxxxx` addresses contain
   ARM-mode code at those file offsets, suggesting a secondary VA mapping
   for data that static analysis cannot fully resolve).

5. After each call, the ioctl shim updates the descriptor's halfword
   counters and accumulates results into `[ctx+0x340]`.

### Property validation in the QC driver

The error string at file `0x2daa57e`:
```
"ERROR: Unrecognized dev property %u in call to kgsl_device_3d_getproperty().\n"
```

confirms that the QC KGSL driver (not the ioctl shim) performs a property ID
switch with an error path for unrecognized IDs. **However, the QC driver
function containing this string could not be located** because:

- No literal pool entries reference any VA form of `0x2daa57e`
- No MOVW/MOVT pairs build this address in either the QC driver code
  (`0x2d90000`–`0x2daa400`) or the ioctl shim (`0x104f`–`0x106` range)
- The QC driver's string section uses an indirect reference mechanism
  (possibly a callback/vtable with a data VA mapping distinct from the
  code VA mapping) that cannot be resolved without the scatter-load
  descriptor

**Therefore, the exact property ID validation logic, expected sizes per
property, and size-check behavior inside the QC driver cannot be determined
from static analysis alone.**

### What CAN be determined about size safety

1. **User-space enforces `size ≤ 0x1E0` (480 bytes)**: the wrapper at
   `0x11809e` returns an error without issuing the ioctl if this check
   fails.

2. **The kernel copies at most the VFS-supplied byte count** into the
   fixed buffer at `[ctx+0x30c]`. The buffer itself is within the
   context struct, whose total size includes at least `0x3A0+` bytes
   (highest accessed offset is `[ctx+0x3a0]`).

3. **The ioctl shim does not independently validate the requested_size
   field** at `buf[+0x1E8]`. It is consumed by the state machine as
   part of the data-processing loop. Whether the QC driver checks the
   size before copying property data is unknown.

### Why property IDs 0–15 with size 0x20 caused a reboot

The data-processing function at `0x106ee8c0` uses `user_data[+0x04]`
(property_type) as a **multiplicand** in the threshold computation:
```
umull r0, r1, r6, r0    ; r6 = property_type, r0 = table1[index]
```

A property_type of 0 would produce `0 × table1[index] = 0`, causing
the threshold comparison and subsequent buffer updates to diverge from
the expected state. Combined with 16 rapid ioctl calls (IDs 0–15), the
accumulated state corruption in the shared descriptor counters and
context variables would propagate across calls, eventually causing:
- An out-of-bounds table index (the index `h0 + h1` grows without bound
  if the counter overflow logic at `0x104f3b68` can't keep up)
- A fault in the QC driver when it receives corrupted arguments from the
  shim
- A watchdog timeout or kernel panic

The reboot is consistent with the architecture: the state machine does
not validate inputs before using them in arithmetic, and invalid inputs
compound across iterations.

---

## Q4 — Handle validation

### Handle values are dynamically generated

A search for the literal value `0x91000001` across the entire ioctl shim
region (`0x104f0000`–`0x1070f000`) and QC DRIVER region
(`0x2d90000`–`0x2dac000`) found **zero matches**. No MOVW/MOVT
instruction pairs building `0x91xxxxxx` values were found either.

The handle values `0x91000001` and `0x91000002` are **computed by the
driver_enter state machine**, not loaded from constants. They are the
output of the 4-step iterative process at `0x104f3146` that calls
`0x106ee8c0` with the driver_enter descriptor at `dev+0x4C`.

### Handle usage in getproperty

The handle (at `buf[+0x00]`) is read by `0x106ee8c0`:
```
0x106ee8ea: ldr      r0, [r4]       ; r0 = user_data[+0x00] = handle
0x106ee8ee: cmp      r0, r5         ; compare against computed threshold
```

The handle value participates directly in the state machine's arithmetic.
It is NOT checked against a handle table or validated as a known device ID.
The function treats it as a numeric input to a threshold comparison.

### Device identity

The QC driver strings confirm two device types:
- `kgsl_device_3d` (Adreno 205 3D engine)
- `kgsl_device_2dvg` (2D vector graphics engine)

From the user-space wrapper in mod3 (global state at VA `0x378928`):
- Handle array at `+0x08`: `[0x00000000, 0x91000001, 0x91000002, 0x00000000]`
- Index 1 → `0x91000001` (used for 3D calls via `device_start` then
  `getproperty`)
- Index 2 → `0x91000002` (used for 2DVG)

The function at `0x11a780` checks `index < 4` before loading a handle,
providing user-space bounds checking on the handle array index.

### What happens with invalid handles

Since the kernel does not validate handles against a table, an invalid
handle value would:
1. Alter the threshold computation in `0x106ee8c0`
2. Cause the state machine to follow a different execution path
   (success/failure branches, counter updates)
3. Potentially produce garbage output data or error results

Whether this causes a fault depends on how far the corrupted state
propagates through the state machine's nested loops. The same mechanism
that caused the reboot with invalid property IDs (Q3) applies: the
arithmetic is not guarded, and invalid inputs compound.

---

## Q5 — Safe next-call recommendation

### Assessment: `getproperty(handle=0x91000001, prop=1, size=0x18)`

**Expected to be safe**, with the following reasoning and caveats:

#### Evidence for safety

1. **Exact match to production call sites**: OWK at `0x1af340` calls
   `getproperty(handle, property=1, size=0x18)` as part of the standard
   KGSL initialization sequence. This is the normal 3D device info query.

2. **User-space validation passes**: size `0x18` < `0x1E0` limit.

3. **Handle is from a successful driver_enter**: the value `0x91000001`
   was returned by the kernel itself, so it represents valid state for
   the current session.

4. **Known-good argument combination**: the OWK browser process
   successfully uses this exact sequence (driver_enter → device_start →
   getproperty(1, 0x18)) during normal GPU initialization.

#### Required preconditions

1. **`driver_enter` (cmd 1) must have been called successfully** in the
   current session, returning the `hobj` with handle `0x91000001`.

2. **`device_start` (cmd 3) should be called first**: the mod3 wrapper
   at `0x11a780` always calls `device_start` before `getproperty`. The
   device_start handler at `0x104f3302` initializes per-channel
   processing state (table offsets at `[ctx+0x338]`, loop bounds at
   `[ctx+0x364]`/`[ctx+0x378]`/`[ctx+0x37c]`). Skipping device_start
   may leave the state machine in an uninitialized state for the first
   getproperty call.

3. **Use only property IDs known from real call sites**: property 1
   (size 0x18), property 2 (size 0x0c), property 5 (size 0x0c),
   property 7 (size 0x08). The kernel state machine is sensitive to the
   property_type value (used as a multiplicand). Do not use property
   ID 0 or untested IDs.

4. **Use the exact matching size for each property**: do not use a
   larger size than expected. The mismatch between the state machine's
   expected processing and an oversized buffer could cause the same
   cascading corruption that produced the reboot with size 0x20.

5. **Call one property at a time**: allow the ioctl to return before
   issuing the next. The descriptor counters at `dev+0x48` accumulate
   state across calls; rapid-fire calls may overflow the counters
   (the overflow handler at `0x104f3b68` halves both counters when
   their sum exceeds 0xFF, but this is designed for normal call rates,
   not bursts).

#### Recommended call sequence

```
1. driver_enter(token, 0)        → hobj, handles
2. device_start(0x91000001, 0)   → start 3D device
3. getproperty(0x91000001, 1, output_buf, 0x18)  → DEVICE_INFO
```

This matches the OWK initialization sequence and is the safest path.

---

## Appendix A — Ioctl context struct field map

| Offset | Size | Description |
|--------|------|-------------|
| +0x04 | 4 | Device struct pointer |
| +0x08 | 1 | Initialized flag |
| +0x0a | 2 | Max observed level (signed halfword) |
| +0x30c | var | User data buffer (ioctl argument copy) |
| +0x338 | 4 | Current descriptor pointer |
| +0x33c | 4 | Command number (kernel-set) |
| +0x340 | 1 | Accumulated result byte |
| +0x344 | 4 | Level/threshold state |
| +0x348 | 4 | Outer-outer loop counter |
| +0x34c | 4 | Outer-middle loop counter |
| +0x350 | 4 | Outer-inner loop counter |
| +0x354 | 4 | Middle-outer loop counter |
| +0x358 | 4 | Middle-inner loop counter |
| +0x35c | 4 | Inner loop counter |
| +0x360 | 4 | Step counter (per-command iterations) |
| +0x364 | 4 | Inner loop bound |
| +0x368 | 4 | Offset accumulator |
| +0x36c | 4 | Bit mask (1 << level) |
| +0x370 | 4 | Bit mask (2 << level) |
| +0x374 | 4 | Computed delta |
| +0x378 | 4 | Middle loop bound |
| +0x37c | 4 | Outer loop bound |
| +0x380 | 4 | Table index |
| +0x388 | 4 | Last resource call result |
| +0x38c | 4 | Flush/writeback flag |
| +0x390 | 1 | Alignment flag |
| +0x394 | 4 | Stream pointer 0 |
| +0x398 | 4 | Stream pointer 1 |
| +0x39c | 4 | Stream pointer 2 |
| +0x3a0 | 4 | Stream pointer 3 |

## Appendix B — Device struct descriptor layout

The device struct at `[ctx+4]` contains an array of 4-byte descriptors
used by the data-processing function at `0x106ee8c0`:

| Offset | Used by | Content |
|--------|---------|---------|
| +0x04..+0x47 | Various commands (variable) | Per-symbol descriptors |
| +0x48 | getproperty/setproperty (cmd 6/7) | {h0:u16, h1:u16} |
| +0x4C | driver_enter (cmd 1) | {h0:u16, h1:u16} |
| +0x90..+0xb8 | Init parameters | Channel config (counts, dimensions) |
| +0xa8 | Resource allocation | Allocator vtable pointer |
| +0xb4 | Table access | Descriptor table base |

Each descriptor `{h0, h1}` tracks the frequency of two outcomes. The
function uses `table1[h0+h1]` as a scaling factor and updates the
counters after each call. The shim handler's overflow logic at
`0x104f3b68` keeps `h0 + h1 ≤ 0xFF`.

## Appendix C — Key function addresses

| VA/file | Description |
|---------|-------------|
| `0x104f2d7c` | Ioctl init (first-call resource allocation) |
| `0x104f2f58` | Main ioctl dispatch entry |
| `0x104f303e` | TBH table (16 halfword entries, commands 0–15) |
| `0x104f3146` | driver_enter handler (cmd 1) |
| `0x104f3206` | driver_exit handler (cmd 2) |
| `0x104f3302` | device_start handler (cmd 3) |
| `0x104f38d0` | getproperty/setproperty handler (cmd 6/7) |
| `0x104f3bce` | regread handler (cmd 8) |
| `0x104f3c36` | regwrite handler (cmd 9) |
| `0x104f3c9c` | waitirq handler (cmd 10) |
| `0x104f3dec` | issueibcmds handler (cmd 11) |
| `0x104f3f0a` | readtimestamp handler (cmd 12) |
| `0x104f4028` | freememontimestamp handler (cmd 13) |
| `0x104f414a` | waittimestampevent handler (cmd 14) |
| `0x104f4290` | writewindow handler (cmd 15) |
| `0x106ee8c0` | Data-processing function (table-driven arithmetic) |
| `0x104782ce` | memcpy (buffer copy) |
| `0x00499894` | Frequency scaling table (word array) |
| `0x00499c98` | Frequency byte table |
| `0x2d90000` | QC DRIVER code start |
| `0x2daa400` | QC DRIVER strings start |

## Appendix D — Limitations and unresolved items

1. **QC driver property function not located**: the
   `kgsl_device_3d_getproperty()` function exists (confirmed by error
   string) but cannot be found via cross-reference. The QC driver's
   string section uses a VA mapping for data that differs from the code
   mapping and cannot be determined without the scatter-load descriptor.

2. **Exact property output structures unknown**: without the QC driver
   property function, the exact output struct layout for each property ID
   (what fields are at what offsets within the returned data) cannot be
   determined. The user-space code treats the output as an opaque blob
   of `requested_size` bytes.

3. **Frequency table contents not dumped**: the tables at `0x00499894`
   and `0x00499c98` are in a kernel region where the VA-to-file mapping
   may differ from the code regions. The file bytes at those offsets
   contain ARM-mode instructions (not data), suggesting a VA translation
   is needed.

4. **Handle generation algorithm not fully traced**: the 4-step iterative
   process in driver_enter that produces handle values like `0x91000001`
   involves the same table-driven arithmetic as the other commands. The
   exact algorithm depends on the initial state of the driver_enter
   descriptor at `dev+0x4C` and the token value, which are session-
   dependent.

5. **Extended commands (16–45) not individually analyzed**: all extended
   commands share a single handler path through the state machine. Their
   specific behaviors depend on device descriptor configuration that
   would require tracing the full initialization chain.
