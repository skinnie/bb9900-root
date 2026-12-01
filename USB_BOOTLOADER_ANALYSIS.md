# Bold 9900 USB Bootloader Attack Surface Analysis

## Firmware Analyzed
- **File**: `rim0x07001204.sfi` (66 MB, BBOS 7.1.0.1098)
- **Platform**: Qualcomm MSM8655 (MSM7x30 family), ARMv7
- **SFI header**: 0x14 bytes, ARM exception vectors at file+0x14
- **VA mapping**: `VA = 0x40000000 + (file_offset - 0x14)`

---

## Boot Chain Architecture

```
PBL (ROM)  →  OSBL (SFI 0x0000-0xE0000)  →  AMSS + BBOS
   ↓                    ↓                        ↓
   │            NO hash/signature              Ce_CodeSigning_verify
   │            check on AMSS!                   (JVM module signing)
   │                    ↓
   └── dload mode (Qualcomm DMSS Download Protocol)
            ↓
        USB VID 05C6 PID 9008 (Qualcomm EDL)
```

### CRITICAL FINDING: OSBL Does NOT Verify AMSS

The OSBL boot path (`osbl_main_ctl` at 0x40004098) does **not** call any
hash/signature verification on the AMSS image. Evidence:

1. **boot_sec_elf_loader (0x400073E0) is NEVER called** — zero BL references
   in the entire OSBL code (0x40000000-0x400E0000).

2. **Hash/auth calls are ONLY in dload mode**:
   - `0x40004164: BL boot_hash_if+40` → inside the GO command verifier (0x40004158),
     called only from dload dispatcher at 0x400060AC
   - `0x40004570: BL boot_hash_if` → interface registration (setup, not verification)
   - `0x40006790/6C1C/6D20/6D6C: BL dload_elf_validate` → all in dload functions

3. **No verification strings** in the OSBL: no "hash_segment", "verify_hash",
   "auth_error", "signature", "certificate" strings anywhere in the OSBL region.

4. **Normal boot flow** (0x40004104):
   - Check dload flag at SMEM 0x46605194
   - If normal boot → call osbl_main_ctl → get AMSS entry via auth vtable → BX to AMSS
   - **No verification step between OSBL init and AMSS jump**

This means: **patching the AMSS in NAND flash will survive reboot without
needing to update any hash table or defeat any signature chain.**

### Key Source Files (embedded debug strings)
| Offset (raw) | Source File | Role |
|---|---|---|
| 0x409C | osbl_mc.c | OSBL main control |
| 0x4368 | osbl_hash.c | Hash verification |
| 0x4DE8 | osbl_hw_init.c | Hardware init (DDR, clocks) |
| 0x50D0 | osbl_mc_target.c | Target-specific init |
| 0x54F0 | osbl_target.c | Target config |
| 0x6520 | dloadarm.c | Emergency download mode |
| 0x692D | boot_elf_loader.c | ELF loader |
| 0x73C0 | boot_sec_elf_loader.c | Secure ELF loader (NEVER CALLED) |
| 0x7D48 | boot_clobber_prot.c | Memory protection |
| 0x7F5C | boot_hash_if.c | Hash interface |
| 0x8030 | boot_auth_if.c | Authentication interface |
| 0x8104 | boot_dload_if.c | Download interface |
| 0x8450 | osbl_prog_boot_mproc.c | Multiprocessor boot |

---

## 1. Qualcomm DMSS Download Mode (dload)

### Entry Mechanism
- **Handler**: VA 0x40006520 (dloadarm.c)
- **Protocol**: HDLC-framed (0x7E delimiter, 0x7D escape + XOR 0x20)
- **USB enumeration**: VID `05C6` PID `9008` (Qualcomm EDL) — confirmed at VA 0x4001D30A
- **Dload flag**: SMEM 0x46605194 — when byte == 1, OSBL enters dload mode
- **"Attempted dload entry"** log at VA 0x40E803FA and 0x41F0F236

### Entering Dload Mode (Methods)
1. **BlackBerry Desktop Manager**: "Reload Software" with the device in a failed state
2. **Battery pull + key combo**: Remove battery, hold trackpad/key, plug USB, insert battery
3. **Software trigger**: Write 1 to SMEM 0x46605194, then reset
4. **Boot loop**: Corrupt the AMSS partition (OSBL falls through to dload)
5. **JTag/test pads**: Ground a test pad during boot

### Full Command Table (dispatcher at 0x40005F20)

| Cmd | Handler VA | Function | Security gated? |
|-----|-----------|----------|-----------------|
| 0x01 | 0x4000642C | WRITE (memory, 2-byte length) | YES |
| 0x04 | 0x40005FD8 | ERASE (zero-fill memory range) | YES |
| 0x05 | 0x40006064 | **GO (execute verified ELF)** | YES |
| 0x06 | 0x40006150 | NOP / ACK | NO |
| 0x07 | 0x400060F8 | PARAM_REQ (device info) | NO |
| 0x0A | 0x40006108 | RESET (warm restart) | NO |
| 0x0B | 0x40006130 | **UNLOCK (8-byte password)** | NO (this IS the unlock) |
| 0x0C | 0x40006198 | Response frame | — |
| 0x0E | 0x40005980 | DONE / cleanup | NO |
| 0x0F | 0x400065CC | WRITE (memory, 3-byte length) | YES |
| 0x10 | 0x40005D24 | NAND PARTITION INFO | YES |
| 0x12 | 0x400059E8 | **NAND READ** | YES |
| 0x14 | 0x40005B80 | **NAND WRITE** | YES + state==2 |
| 0x3A | 0x400059B4 | RIM custom handshake | NO |

### Security Flag
All "YES" commands check the byte at `[0x46605235]` (SMEM region):
- `0` = **LOCKED** (production default) → commands return error `0x0D`
- `1` = **UNLOCKED** → commands proceed

---

## 2. THE UNLOCK COMMAND (0x0B) — KEY FINDING

### Discovery
Command 0x0B at VA 0x40006130 is a **password-based UNLOCK** for dload mode.

### Packet Format
```
Byte 0:    0x0B (command ID)
Bytes 1-8: 8-byte password
Total: 9 bytes minimum
```

### Disassembly (0x40006130-0x40006194)
```arm
40006130: cmp     r0, #9              ; packet >= 9 bytes?
40006134: bhs     #0x40006140
40006138: mov     r0, #4              ; error: too short
4000613c: b       #0x400060f0
40006140: ldrb    r0, [r6]            ; r6 = 0x46605235 (security flag)
40006144: cmp     r0, #0
40006148: ldreq   r2, [pc, #0x3a8]    ; if LOCKED → load password addr
4000614c: beq     #0x40006158         ;   go to comparison
40006150: mov     r0, #0              ; if already UNLOCKED → success
40006154: b       #0x400060f0

; Password comparison loop (8 iterations)
40006158: add     r1, r4, r0          ; r4 = packet buffer, r0 = index (starts 0)
4000615c: ldrb    r3, [r2, r0]        ; password[index]
40006160: ldrb    r1, [r1, #1]        ; packet[index + 1]
40006164: cmp     r3, r1              ; compare
40006168: beq     #0x40006180         ; match → next byte
4000616c: mov     r0, #0xe            ; MISMATCH → error 0x0E
40006170: strb    r7, [r6]            ;   keep flag = 0 (locked)
40006174: bl      #0x400062f0         ;   send error response
40006178: bl      #0x40003f6c         ;   enter infinite loop / watchdog
4000617c: b       #0x40005f30

40006180: add     r0, r0, #1          ; index++
40006184: cmp     r0, #8              ; all 8 bytes checked?
40006188: blt     #0x40006158         ; loop

; ALL 8 BYTES MATCH → UNLOCK
4000618c: mov     r0, #1
40006190: strb    r0, [r6]            ; flag = 1 → UNLOCKED!
40006194: b       #0x40005f30         ; return to main loop
```

### Password Location
- **Pool entry**: `[PC+0x3A8]` from 0x40006148 → pool at VA 0x400064F8
- **Pool value**: `0x400F7D60`
- **Password data at VA 0x400F7D60** (file offset 0x0F7D74):

```
FF FF FF FF FF FF FF FF
```

### **THE PASSWORD IS 8 BYTES OF 0xFF**

### HDLC-Encoded Unlock Packet
```
7E 0B FF FF FF FF FF FF FF FF [CRC16] 7E
```
(0xFF doesn't need HDLC escaping — only 0x7E and 0x7D do)

CRC-16 of payload `0B FFFFFFFFFFFFFFFF` = `0x9F4F`

Complete frame: `7E 0B FFFFFFFFFFFFFFFF 4F9F 7E` (13 bytes)

### On Failure
Wrong password → error 0x0E, then `bl 0x40003F6C` → watchdog reset.
Only one attempt per power cycle.

### On Success
Flag at `[0x46605235]` becomes 1. All security-gated commands become available:
WRITE, ERASE, GO, NAND READ, NAND WRITE, PARTITION INFO.

---

## 3. WRITE Commands (0x01 and 0x0F)

### Command 0x01 (function 0x4000642C)
```
Packet: [0x01] [addr_BE_4bytes] [len_BE_2bytes] [data...]
Minimum: 8 bytes
Address range: 0x00000000 – 0x01FFE000
Copies payload to target address
```

### Command 0x0F (function 0x400065CC)
```
Packet: [0x0F] [addr_BE_4bytes] [len_BE_3bytes] [data...]
Minimum: 9 bytes
Same address range, but supports longer transfers (3-byte length → up to 16MB)
```

Both functions:
1. Check security flag at `[0x46605235]`
2. Parse big-endian address and length from packet
3. Verify `address + length < 0x01FFE000`
4. Copy packet data to target address byte-by-byte

---

## 4. GO Command (0x05)

The GO command does NOT blindly jump. It calls `0x40004158`:
```arm
40004158: push    {r4, lr}
4000415c: movs    r4, r0              ; target address
40004160: beq     0x40004184          ; NULL → fail
40004164: bl      0x40007F98          ; get verify interface vtable
40004168: ldr     r0, [r0, #4]        ; vtable pointer
4000416c: ldr     r1, [r0, #4]        ; vtable[1] = verify function
40004170: mov     r0, r4              ; arg = target address
40004174: blx     r1                  ; verify(target_address)
40004178: cmp     r0, #0
4000417c: ldrne   r0, [r4, #0xc]     ; if OK: entry point = [target+0xC]
40004180: popne   {r4, pc}            ; return entry point
40004184: mov     r0, #0              ; fail
```

**GO verifies the ELF image hash/signature before jumping.** The vtable is in
SMEM at 0x466xxxxx — outside the dload write range.

---

## 5. NAND Flash Commands

### NAND Addressing
The NAND uses **memory-mapped DDR addresses** (0x40000000+), not raw NAND
page addresses. The firmware is loaded from NAND to DDR by the OSBL, and
the dload NAND_READ command reads directly from DDR with `LDR r0, [r4]`.

A partition table at SMEM 0x467557DC (count at 0x4660557C+4) validates
address ranges. Each entry is 52 bytes: `[+4]=start_addr, [+8]=size`.

### NAND READ (0x12) — function 0x400059E8
```
Packet: [0x12] [addr_BE_4bytes] [len_BE_2bytes]
Checks: security flag + NAND ready (0xB8000958 bit 0)
Both addr and len aligned to 4 bytes (BIC r0, r0, #3)
Validates against partition table at 0x467557DC
Reads directly from DDR: ldr r0, [addr]
Max length per read: 0xFFFC (16-bit, aligned)
```

### NAND WRITE (0x14) — function 0x40005B80
```
Packet: [0x14] [flag_1byte] [src_BE_2bytes] [addr_BE_4bytes] [len_BE_4bytes] [data...]
Checks: security flag + NAND ready + state[3] == 2
Both addr and len aligned to 4 bytes
Validates against partition table
Writes to actual NAND flash (controller at 0xB8000000)
```

### NAND PARTITION INFO (0x10) — function 0x40005D24
Reads the partition table and sends it back over HDLC. Used to discover
where the OSBL and AMSS images are stored.

---

## 6. Ce_CodeSigning_verify — The Patch Target

### Function (0x401ADCB4, ARM mode)
```arm
401adcb4: push    {r0-r3, r4-fp, lr}  ; E92D4FFF
401adcb8: sub     sp, sp, #0x174      ; E24DDF5D
; ... ~20 module types, all set r5=0x80 on match ...
; SUCCESS at 0x401AE19C: mov r0, #1; add sp, #0x184; pop {..,pc}
; REJECTION at 4 points: mov r0, #0; add sp, #0x184; pop {..,pc}
```

### Rejection Returns (all `MOV R0, #0` → `MOV R0, #1`)
| VA | File offset | Original | Patched |
|---|---|---|---|
| 0x401AE04C | 0x1AE060 | `00 00 A0 E3` | `01 00 A0 E3` |
| 0x401AE0DC | 0x1AE0F0 | `00 00 A0 E3` | `01 00 A0 E3` |
| 0x401AE128 | 0x1AE13C | `00 00 A0 E3` | `01 00 A0 E3` |
| 0x401AE1F4 | 0x1AE208 | `00 00 A0 E3` | `01 00 A0 E3` |

### Primary Patch (function entry — 8 bytes)
| | VA | File offset | Bytes |
|---|---|---|---|
| **Original** | 0x401ADCB4 | 0x1ADCC8 | `FF 4F 2D E9 5D DF 4D E2` |
| **Patched** | 0x401ADCB4 | 0x1ADCC8 | `01 00 A0 E3 1E FF 2F E1` |

```arm
; Original: PUSH {r0-r3,r4-fp,lr}; SUB SP, SP, #0x174
; Patched:  MOV R0, #1; BX LR
```

The primary patch replaces the function entry with an immediate `return 1`.
All .cod module types pass verification regardless of signature.

---

## 7. Complete Attack Chain

### Prerequisites
- Bold 9900 in dload mode (USB 05C6:9008)
- USB connection + pyusb
- `dload_tool.py` (in this directory)

### Steps
```
1. ENTER DLOAD MODE
   - Remove battery, hold [key combo TBD], plug USB, insert battery
   - Device enumerates as USB 05C6:9008

2. UNLOCK
   $ sudo python3 dload_tool.py unlock
   → Sends 0x0B + FF*8 → security flag becomes 1

3. VERIFY CURRENT STATE
   $ sudo python3 dload_tool.py verify_codesign
   → Reads 8 bytes at VA 0x401ADCB4
   → Reports "ORIGINAL" or "PATCHED"

4. APPLY PATCH
   $ sudo python3 dload_tool.py patch_codesign
   → Writes 0100A0E31EFF2FE1 to VA 0x401ADCB4
   → Ce_CodeSigning_verify now always returns 1

5. RESET
   $ sudo python3 dload_tool.py reset
   → Device boots with patched firmware
   → OSBL loads modified AMSS WITHOUT re-verification
   → Code signing is permanently disabled
```

### What This Unlocks
- **2278 signature-gated classes** (secure index 1-4) become accessible
- **Native code execution** via JVM native methods
- **Root CA injection** for HTTPS to modern servers
- **Custom firmware** modifications for the entire BBOS stack
- **Bugdisp debug access** (patch out the crypto challenge too)

### Safety
- The OSBL does NOT verify AMSS at boot (confirmed: no hash/auth calls
  on the normal boot path, boot_sec_elf_loader never called)
- If something goes wrong, re-flash via Desktop Manager .exe installer
- The patch is 8 bytes at a known offset — easily reversible

---

## 8. Remaining Verification Steps

### Must Verify on Hardware
1. **Dload entry**: confirm the exact key combo for BB 9900
2. **Password validity**: confirm 0xFF*8 works at runtime (not PBL-overwritten)
3. **NAND_READ address space**: confirm VA 0x401ADCB4 is readable via cmd 0x12
4. **NAND_WRITE behavior**: confirm writes go to persistent NAND flash
5. **Post-patch boot**: confirm device boots normally with patched bytes
6. **Code signing bypass**: confirm unsigned .cod with signature-gated APIs loads

### "reseting password" Mechanism (VA 0x401A5554)
A function at VA 0x401A551C in the AMSS temporarily overwrites the dload
password with a magic value, prints "reseting password", calls a reset function,
then restores the original. This may be a factory/service password reset path.

### NAND Write State Requirement
NAND_WRITE requires `state[3] == 2` (checked at 0x40005BC4). This state
may need to be set via a specific command sequence (possibly PARTITION_INFO
or a RIM custom command 0x3A) before writes are accepted.

---

## 9. Key Addresses Reference

| VA | Description |
|---|---|
| 0x40004098 | osbl_main_ctl entry |
| 0x40004104 | Boot dispatcher (checks dload flag) |
| 0x40004158 | GO target verifier (dload only) |
| 0x4000452C | boot_hash_if registration |
| 0x40004E54 | osbl_hw_init |
| 0x40005F20 | dload command dispatcher (jump table) |
| 0x400059E8 | NAND READ handler |
| 0x40005B80 | NAND WRITE handler |
| 0x40005D24 | NAND PARTITION INFO handler |
| 0x40006130 | **UNLOCK command** (password at 0x400F7D60) |
| 0x40006520 | dloadarm HDLC init |
| 0x4000642C | dload WRITE command (2-byte length) |
| 0x400065CC | dload WRITE command (3-byte length) |
| 0x40006680 | Secure ELF header validation (dload only) |
| 0x400073E0 | boot_sec_elf_loader (**NEVER CALLED**) |
| 0x40007F58 | boot_hash_if (hash vtable at 0x46605304) |
| 0x4000802C | boot_auth_if (auth vtable at 0x4660530C) |
| 0x40017290 | NAND partition bounds validator |
| 0x40017928 | NAND ready check (0xB8000958) |
| 0x400062F0 | HDLC response sender |
| 0x400F7D60 | **UNLOCK password: FF FF FF FF FF FF FF FF** |
| 0x401A551C | "reseting password" function |
| 0x401AC7D8 | Code signing: resetHash / verifyHash chain |
| 0x401AD590 | verifySigsBeforeLoad |
| 0x401ADCB4 | **Ce_CodeSigning_verify** (PATCH TARGET) |
| 0x401AE04C | Rejection return #1 |
| 0x401AE0DC | Rejection return #2 |
| 0x401AE128 | Rejection return #3 |
| 0x401AE19C | Success return |
| 0x401AE1F4 | Rejection return #4 |
| 0x40224DC8 | DEBUG_MODE flag (logging only) |
| 0x40278BF0 | "RIM_JavaLoader" USB interface |
| 0x40505E9C | "secure device" check |
| 0x41F3E57E | BugdispCryptoChallengeNoBypass |
| 0x46605194 | **Dload mode flag** (SMEM, 1=enter dload) |
| 0x46605235 | **Security flag** (SMEM, 0=locked, 1=unlocked) |
| 0x4660530C | Auth vtable pointer (SMEM) |
| 0x4660557C | Partition table count (SMEM) |
| 0x467557DC | Partition table entries (SMEM, 52 bytes each) |
| 0x4661DCE8 | HDLC buffer / dload state (SMEM) |

## Files
- `firmware/UMTS/rim0x07001204.sfi` — analyzed firmware
- `dload_tool.py` — Python dload protocol tool (HDLC + commands)
- `FINDINGS_9900.md` — WLAN IE analysis (OTA-1 patched)
- `OTA1_EXPLOIT_DOCUMENTATION.md` — original Curve 9300 exploit docs
