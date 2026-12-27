# BB 9900 OS 7.1.0.1098 — Signing / "Patched OS" Re-Audit (2026-12-27)

Scope: offline static re-audit of the "patched OS / persistent signing bypass" route for
BB 9900 **OS 7.1.0.1098 / PL 5.1.0.705** (`firmware/UMTS/rim0x07001204.sfi`, 69,103,172 B,
sha256 `6704239f6634fd0b36ef43c81d82788b8f2379a68901d000d5873e7521ec2145`).

No device/USB was touched; no existing repo file was modified. All scripts/outputs are under
`astra_out_js/claude_1098_signing/`.

Evidence grades used below:
- **VERIFIED** — read directly from the 1098 SFI bytes / stock `.cod` bytes / live-test log in repo.
- **INFERRED** — derives from verified code/structure but requires an unchecked assumption.
- **UNTESTED** — stated as a hypothesis; no direct evidence yet.

Reproduce with:
```
python3 astra_out_js/claude_1098_signing/sfi1098_strings.py
python3 astra_out_js/claude_1098_signing/sfi1098_secure.py
python3 astra_out_js/claude_1098_signing/sfi1098_integrity.py
python3 astra_out_js/claude_1098_signing/cod_sig_verify_1098.py
python3 astra_out_js/claude_1098_signing/find_callers_1098.py 0x401a4e40
```
VA mapping for the first SFI code/load block: **VA = 0x40000000 + (file_offset − 0x14)**.
The second block (header file 0x1c9f162, load 0x49ad0000, entry 0x49ad00e0) has image base
file **0x1c9f142** (its D7A82D1F header sits at VA load+0x20, exactly like block 1;
module-info struct at file 0x1c9f222 = VA 0x49ad00e0).

---

## 1. Executive summary

1. **The 1098 "secure" signing formula is NOT the 9930 session-18 formula.** On 1098:
   `secure = (ctx->0x70 != 0) ? 1 : (ctx->0x78 != 0)` (**VERIFIED**, helper `0x401a4e40`).
   `Ce_CodeSigning_verify` (`0x401adcb4`) calls that helper at `0x401ae134`; when it returns 0 it
   calls fallback `0x401adc68` which returns 1 unconditionally, so **an unsigned module is accepted
   (and its key marked verified) when `secure == 0`** (**VERIFIED**).
2. **Property ID 0x32 is not the secure flag on 1098.** JVM init (`0x401a095c`) reads config
   property `0x31` → `ctx+0x1a0` and **`0x32` → `ctx+0x198`** (`0x4024be3c(0,X,ctx+off)` at
   `0x401a0b90/0x401a0ba4`). The only 1098 consumer of `ctx+0x198/0x19c` is the 64-bit tick getter
   `0x401a2d60` (`adds/adc` clock + prop 0x32). This matches live 342 behaviour
   (`KERNEL_RW_ROOT_PROGRESS.md`: tag 0x32 low word changes with time) (**VERIFIED**).
   `ctx+0x1ac` is set to 1 unconditionally at `0x401a0bf0` and only gates the tick getters.
3. **What actually feeds `secure` on 1098** (**VERIFIED**):
   - `ctx+0x70` = `(byte[sp+0x44] != 0)` where `sp+8` was filled by **`RimGetDeviceHardwareInfo`**
     (import stub `0x404c3bcc` → `0x49d8314b`; obfuscated name at `0x404c3bb0..` XOR 0xFF).
     Struct offset = 0x44−0x08 = **0x3c**.
   - `ctx+0x78` = value of persistent/hashed config property `(0xc10c7fcd, 0x75e94c2a)` via
     `0x4019305c` → `0x40192e8c` (policy object `[0x47804b3c]`, bit 14 of `[obj+0x1f4]`) →
     `0x401cda58` (entry magic `0xffff4446`, returns `[entry+4]`).
   - `ctx+0x79` = same lookup for token `(0x4a4adcd7, 0x6e436e26)`; `ctx+0x79` feeds the "app"
     helper `0x401a4ed0`, not `Ce_CodeSigning_verify`.
   - `ctx+0x71`, `ctx+0x74`, `ctx+0x39`, `ctx+0x3b`, `ctx+0x4284` are other fields (not in the
     signing gate).
4. **Software-visible toggle exists but is conditional.** The BORK/Nessus debug command dispatcher
   (`0x4019bfe8`, jump table `0x4019c014`) has commands:
   - `0x40/0x41` = set APP property `(0x4a4adcd7,0x6e436e26)` ON/OFF → writes `ctx+0x79`
   - `0x42/0x43` = set DEV property `(0xc10c7fcd,0x75e94c2a)` ON/OFF → writes `ctx+0x78`
   (`0x4019d09c..0x4019d124`, helper `0x4019bc50` → `0x401930dc`/`0x4019315c`).
   BORK itself is gated by `0x401a4e88` (returns 1 iff `secure == 0` OR
   `(ctx+0x70==0 && ctx+0x78!=0)` OR `1 <= ctx+0x74 <= 0x63`; else 0) and reached from
   `0x40225808/0x40225830` (`"%sBORK '%s'"`), which proceeds only when `0x401a4e88() != 0`.
   However on a retail/fused device **`ctx+0x70` itself may be nonzero, in which case clearing
   `ctx+0x78` cannot make `secure == 0`**. Whether `ctx+0x70` is 0 or 1 on a 1098 handset is
   **UNTESTED**; it is the single most important measurement left.
5. **342 (5.1.0.276) has the identical structure** (same offsets `+0x70/+0x78/+0x79/+0x198/+0x1a0`,
   same token pairs, same JVM-init logic; only main ctx pointer global differs: 342 `0x47800390`,
   1098 `0x47800348`; JVM-init 342 `0x401a00e4` vs 1098 `0x401a095c`). So the
   "9900 = hardware fuse vs 9930 = prop 0x32" contradiction is best explained by the 9930
   session-18 note mis-attributing a context offset (session-30 for the same 9930 lists
   `+0x70/+0x71/+0x78/+0x79` as policy bytes, matching 1098). A true 5.1.0.699 vs 5.1.0.705
   divergence cannot be ruled out without the 9930 SFI, but it is not needed to explain 9900/1098.
6. **1098 SFI integrity structure matches 342's shape but with new counts/keys** (**VERIFIED**):
   header magic `0xc3d0e193` @0x200 (size 0xf4), module-info `0x400f9a90`, flags 0xf,
   keyid `0x009c0033`, cert ptr `0x40680328`, record block `0x164/0x68`; version string
   "5.1.0.705" @0x2a8; `u16[4]` counts at 0x2b4 = `[0x45,0x17,0x1a6,0x08]` (i.e. 69, 23, 422, 8);
   pointers at 0x2bc/0x2c0/0x2c4 = `0x5c4798 / 0x5c47d0 / 0x5c47f0`.
   `0x5c47f0` starts **exactly 69 32-byte hash records** (28-byte hash + u32 length) ending at
   `0x5c5090`; sum of lengths = 16691 → ×0x1000 = 0x4133000 (68,366,336 B = **98.93 %** of the SFI),
   consistent with page-granular coverage. These 69 records are the tail of a longer run (753 records
   at `0x5bd690..0x5c34b0`, zero-length record at `0x5c34b0`, then 222 records at
   `0x5c34d0..0x5c5090`; `0x5c47f0` is record index 153 of run 2).
7. **CFP signature records** (**VERIFIED**): two all-0xFF ("not signed") triplets at file
   `0x0f70866/0x0f70922/0x0f709de` and `0x3128596/0x3128652/0x312870e`; signed triplets
   (`RIMOS-ECC-SHA512/256` + `RIMOSSA1`, plus `RIMUMP-*`) at bodies
   `0x31287c8/0x3128884/0x3128940`, `0x31b8e84/0x31b8f40/0x31b8ffc`,
   `0x36c43bc/0x36c4478/0x36c4534`, and the EOF footer set
   `0x41e6bfc/0x41e6cb8/0x41e6d74`. Exact signed byte ranges are not derivable from the SFI alone.
8. **Boot-time rejection of modified SFI code is already proven on the same family (5.1.0.276)**:
   exact-CRC-verified patched group `0x191..0x198` → red LED, stays `0fca:0001`
   (`CONCLUSIONS_2026-12-18.md`). Zeroing the count field at 0x2b4 also failed (`COORD.md`,
   "TEST A RESULT: FAILED", `0fca:0001`). Simple count-zero and code-patch hypotheses are therefore
   **REFUTED on 5.1.0.276**; 1098-specific metadata/root-hash/not-signed edge cases are **UNTESTED**.
9. **COD signature coverage is now cryptographically VERIFIED**: stock 1098
   `net_rim_crypto-10.cod` record 0 (`key 0x33`) verifies with the 1098 SFI key blob at VA
   `0x40506a35`: `sig^3 mod n = 00 01 || FF×105 || 00 || SHA1(file[0:0x14b58])`
   (`SHA1(header+code+data) = 15a2073f8ca1a33e27baa1da125fdce7b82dec4a`). **The data section —
   including class-defs with `secureIndex` — is covered by the COD signature.** So changing
   `secureIndex` while keeping signatures produces an invalid signature (live 0x6F precedent on
   342 for data-patched crypto certs, NOTES.md 2026-12-01). Note: the recovered padding has **no
   ASN.1 DigestInfo** (raw 20-byte SHA-1 at offset 108); the exact strictness of the 1098 verifier
   comparison (`0x40235a7c` → `0x40260554`) is open (see §4.6).
10. **Unsigned `reentry.cod` working from the UI on 342 is consistent with all gates**: unsigned
    modules are admitted to the module store with warnings (third-party unsigned allowed) and can
    link/run only pure-Java code that references classes with `secureIndex == 255`; they cannot
    reference secureIndex≠255 system classes (`VerifyError`), cannot call protected/native methods,
    and cannot auto-start (AppManager needs RRT key `0x545252`). The 1098 link gate chain
    (`0x401e7c4c` → `0x401d9728`/`0x401a1ec4` → `0x4019113c` → `0x401d98b4`) is structurally
    identical and explicitly skips `0xff` records; a lookup miss returns **GRANTED**.
11. **Tethered/PC-assisted routes remain the only untested lane with historical validity**
    (PSIRT 000036557 / Cellebrite RAMLoader "command 8" piggyback; Loader.exe host verify-skip;
    BootROM/RAMLoader). Known blockers: 9900 never exposes bare Qualcomm EDL (`05c6:9008`);
    BootROM mode only answers 0x07/0x0A/0x0B; RAMLoader mode rejected (0x09); unsigned LDRAppend
    rejected; RAMLoader 8001 protocol shows only erase/write/query/reboot (no exec found);
    Loader.exe skip is host-side only and device-side `WRITE_RAM_VERIFY`/`EXECUTE_RAM` remains.
    Smallest offline discriminator: disassemble the 9900 `Loader.exe` RAM-command path and the
    signed-LDRAppend BootROM protocol expectations (and, if BootROM can be read via any channel,
    dump/reverse the verifier).

---

## 2. Reconciled secure-flag model for 1098 (Task 1)

### 2.1 JVM init and where the flags come from (`0x401a095c`)

| VA | bytes | instruction | meaning |
|---|---|---|---|
| `0x401a095c` | `f04f2de9` | `push {r4-r8,sb,sl,fp,lr}` | JVM init start |
| `0x401a0998` | `48a300e3 80a744e3` | `movw sl,#0x348; movt sl,#0x4780` | `sl = 0x47800348` (global JVM ctx pointer) |
| `0x401a09cc` | `08008de2` | `add r0, sp, #8` | `&stack_hwinfo` |
| `0x401a09d0` | `7d8c0cfa` | `blx 0x404c3bcc` | call import stub **`RimGetDeviceHardwareInfo`** (target literal `0x49d8314b`) |
| `0x401a09d4` | `4440dde5` | `ldrb r4, [sp, #0x44]` | hwinfo byte at struct offset **0x3c** |
| `0x401a09e4` | `7000c1e5` | `strb r0, [r1, #0x70]` | **`ctx+0x70 = (r4 != 0)`** |
| `0x401a09ec` | `7100c1e5` | `strb r0, [r1, #0x71]` | `ctx+0x71 = ldrb[sp+8]` |
| `0x401a0a58` | `2a1c04e3 e91547e3` + `cd0f07e3 0c014ce3` | `movw/movt` | token `(0xc10c7fcd, 0x75e94c2a)` |
| `0x401a0a68` | `7bc9ffeb` | `bl 0x4019305c` | hashed-property value lookup |
| `0x401a0a70` | `7800c1e5` | `strb r0, [r1, #0x78]` | **`ctx+0x78 = DEV secure property`** |
| `0x401a0a74..0a8c` | token `(0x4a4adcd7, 0x6e436e26)` `bl 0x4019305c`; `7900c1e5` | | **`ctx+0x79 = APP secure property`** |
| `0x401a0b1c` | `740081e5` | `str r0, [r1, #0x74]` | `ctx+0x74 = 0x402379e8()` |
| `0x401a0b3c..0b74` | `mov r1,#0x31`; `bl 0x4024be3c` | | config read id **0x31** → `ctx+0x1a0` (8 B) |
| `0x401a0ba4..0bb0` | `mov r1,#0x32`; `add r2,r0,#0x198`; `bl 0x4024be3c` | | config read id **0x32** → **`ctx+0x198` (8 B)** |
| `0x401a0bf0` | `ac91c0e5` | `strb sb, [r0, #0x1ac]` | **`ctx+0x1ac = 1`** (sb=1) |

Obfuscated import name decode (script `sfi1098_secure.py`): bytes at `0x404c3bb0..0x404c3bcf`
XOR 0xFF = `"RimGetDeviceHardwareInfo"` (the previous record at `0x404c3a9c` decodes to
`"RimGetBatteryVoltage"`). Stub `0x404c3bcc`: `004b1847` = `ldr r3,[pc,#0]; bx r3`,
literal @`0x404c3bd0` = `0x49d8314b` (Thumb bit set → target `0x49d8314a` in block 2).
Offline resolution of the target's code is blocked: linear block-2 mapping puts `0x49d8314a` at
file `0x1f5228c`, which is zlib error-string data; block 2 clearly has internal module/section
layout beyond a single base+offset. **What is VERIFIED is the caller semantics**: the hwinfo
struct byte at +0x3c → `ctx+0x70 = (byte != 0)`; the exact hardware register/fuse read inside
`RimGetDeviceHardwareInfo` is UNRESOLVED offline (likely fused/hardware security state given the
API name; INFERRED).

### 2.2 Secure helper and gate

`0x401a4e40` (**VERIFIED**):
```
ldr r0, [0x47800348]        ; ctx = *(u32*)0x47800348
ldrb r3, [r0, #0x70]
cmp r3, #0
ldrbeq r0, [r0, #0x78]      ; if ctx->0x70 == 0: return ctx->0x78
movne r0, #1                ; else return 1
bx lr
```
=> **`secure(ctx) = (ctx->0x70 != 0) || (ctx->0x78 != 0)`** (note: `ctx->0x70` wins and returns
exactly 1; otherwise the byte at `ctx->0x78` is returned).

Related helpers (**VERIFIED**):
- `0x401a4ed0` ("app"): `if (0x401a4e40()!=0) return 1; else return (ctx->0x79 != 0)`.
- `0x401a4e0c`: returns `(ctx->0x70 == 0) && (ctx->0x78 != 0)` (inverse-ish probe).
- `0x401a4e88` (BORK gate): returns 1 if `0x401a4e40()==0` (unlocked), else 1 if
  `0x401a4e0c()!=0`, else 1 if `1 <= (ctx->0x74) <= 0x63`, else 0. (On a locked retail device
  with `ctx->0x70!=0`, the result depends on `ctx->0x74` — value UNTESTED.)

`Ce_CodeSigning_verify` (`0x401adcb4`) gate sequence (**VERIFIED**):
- `0x401adf60 bl 0x401a9be8` → `r7 = 0x4780463c` (module-signature context; getter below).
- Earlier crypto path sets `[sp+0x10]` = signature-OK flag; `0x401ae0e8..0x401ae128` on failure
  logs `"Ce_CodeSigning_verify failed"` and returns 0.
- `0x401ae134 bl 0x401a4e40` (`secure`); `0x401ae138 cmp r0,#0`; `0x401ae13c bne 0x401ae14c`
  (if secure ≠ 0 keep the crypto-OK flag).
- `0x401ae140..0x401ae148`: if `secure == 0`, call **`0x401adc68`** (fallback), store its return
  as the OK flag. **`0x401adc68` returns 1 unconditionally** (`0x401adca8 mov r0,#1`).
- `0x401ae14c ldrb r0,[sp,#0x10]; cmp r0,#0; beq 0x401ae1a8`: on accept path it records the
  verified key mask (`ctx+0x108`/`ctx+0x10c`) or caches key material at `ctx+0x7c/0x80/0x84`;
  on reject path `0x401ae1a8..0x401ae1f0` logs **`"%s%s(%d) no sig from 0x%x"`** and returns 0.

Thus: **when `secure == 0`, ANY module (missing/unsigned) is treated as verified for the requested
key ID** (the logout `"no sig from 0x%x"` is bypassed; fallback=1). When `secure != 0`, missing
signatures log `no sig from 0x%x` and return 0 (the per-key wrapper still lets an unsigned module
install with warnings/allowed third-party policy, but the key is not recorded — see §4.1).

Context layouts (**VERIFIED**):
- **JVM security ctx** — pointer from global `0x47800348` (value itself is runtime RAM BSS, not in
  SFI; whether it aliases `0x4780463c` is **UNRESOLVED/INFERRED unlikely** because +0x78 is used
  differently in the two places):
  `+0x70` byte (hardware/device secure), `+0x71` byte, `+0x74` u32, `+0x78` byte (dev property),
  `+0x79` byte (app property), `+0x1a0/0x1a4/0x1a8` (prop 0x31 + tick delta), `+0x1ac` byte =1,
  `+0x198/0x19c` (prop 0x32 64-bit time offset), `+0x4284` byte, `+0x39/+0x3b` bytes.
- **Module-signature ctx** — literal `0x4780463c` returned by `0x401a9be8`:
  `+0x78/+0x7c/+0x80` = cached key tuple (id/len/etc.), `+0x84..+0x103` = 128-byte key blob,
  `+0x108`/`+0x10c` = verified-key bitmask tables.

### 2.3 Hashed property lookup chain (`0x4019305c` → `0x40192e8c` → `0x401cda58`)

- `0x4019305c(lo,hi)`: stack-bounds check, calls `0x40192e8c(lo,hi,0)`; if non-null entry pointer,
  tail-calls `0x401cda58(obj, entry)`.
- `0x40192e8c`: `obj = *(u32*)0x47804b3c`; checks `ubfx r1, [obj+0x1f4], #0xe, #1`; if 0 returns
  NULL; else looks up token `(lo,hi)` (via `0x401cdab4` → `0x40263d8c/0x40263f58`).
- `0x401930dc(lo,hi)` / `0x4019315c(lo,hi)`: same lookup but writes property value **1 / 0**
  (`0x401c3e88(obj, entry, value)`, entry magic `0xffff4446`, value at `+4`).
- This is the property/authorization object also used by the secure-API gate (`0x4019113c`).

### 2.4 Property `0x32` is a tick offset on 1098 (VERIFIED)

`0x401a2d60`:
```
ldr r0, [0x47800348]        ; ctx
ldrb r0, [r0, #0x1ac]       ; ctx+0x1ac (set to 1 in JVM init)
if 0 -> return 0xffffffff / 0xffffffff
bl 0x401a2ce4               ; current tick/time
ldr r2, [0x47800348]
ldr r3, [r2, #0x19c]        ; prop 0x32 high
ldr r2, [r2, #0x198]        ; prop 0x32 low
adds r0, r0, r2
adc  r1, r3, #0
```
Prop 0x31 is used the same way at `0x401a2b68` (`ctx+0x1a8 + ctx+0x1a0/0x1a4`).
No reference to `ctx+0x198/0x19c` exists in `Ce_CodeSigning_verify` or `0x401a4e40`.
Live 342 note `KERNEL_RW_ROOT_PROGRESS.md` ("NVS tag 0x32 clarification": low word changes with
time) independently confirms this is a clock offset.

### 2.5 Software-visible path: BORK/Nessus debug commands (VERIFIED code; reachability UNTESTED)

Dispatcher `0x4019bfe8` takes command id in r1 (`cmp r1,#0x58`, jump table at `0x4019c014`):
- **0x40 / 0x41** → handler `0x4019d0e4`: sets APP token `(0x4a4adcd7,0x6e436e26)` ON (0x40) or
  OFF (0x41) via `0x4019bc50`; returns value stored **`strb r0,[ctx+0x79]`** at `0x4019d124`.
- **0x42 / 0x43** → handler `0x4019d09c`: sets DEV token `(0xc10c7fcd,0x75e94c2a)` ON (0x42) or
  OFF (0x43); stores **`strb r0,[ctx+0x78]`** at `0x4019d0dc`.
- Handler `0x4019bc50` writes through `0x4019315c` (OFF) / `0x401930dc` (ON) → updates the
  property table object `[0x47804b3c]`. Whether that update also persists to NVFF flash is not
  verified offline; even RAM-only would affect the current boot's `secure` gate.
- Reached from `"%sBORK '%s'"` handler around `0x40225808` (calls `0x401a4e88` then parser
  `0x401a193c` → `0x4019bfe8`). Caller of `0x401a193c` = `0x40225830` (only BL caller).
  BORK access from USB was previously gated/rejected on 9900 JavaLoader (`NOTES.md`: opcode 0x9A
  timeout/gated; `0x92` NvStoreDump rejected 0x6F on JL during a BbDevMgr-channel issue, so that
  rejection is not by itself a clean lock oracle). Reachability of BORK on 1098 is **UNTESTED**.

### 2.6 Reconciliation vs prior claims

| Claim | 1098 evidence | verdict |
|---|---|---|
| `CLAUDE_PERSISTENCE_SETTINGS.md`: NVS tag/property 0x32 is a clock/time offset; signing policy is separate | 0x401a0ba4 reads id 0x32 → ctx+0x198; only consumer 0x401a2d60 tick; live 342 low word changes with time | **CONFIRMED for 1098/342** |
| same doc: policy is "hardware-fused via ctx+0x70" | ctx+0x70 = (RimGetDeviceHardwareInfo +0x3c != 0); ORed with ctx+0x78 (hashed persistent property). Not solely a raw register read but semantically gated by hardware-info byte | **MOSTLY CORRECT, refine wording** (ctx+0x70 is derived from hardware-info API; ctx+0x78 also ORed) |
| 9930 session18: `secure = (prop 0x32 != 0) || (ctx+0x6C != 0)` | Not found on 1098: prop 0x32 at ctx+0x198 (time), secure uses ctx+0x70/0x78; 342 identical to 1098. 9930 session30 (same 9930) lists ctx+0x70/0x71/0x78/0x79 as secure policy bytes | **NOT REPRODUCED; likely session18 offset/property misattribution (or build difference untestable offline)** |
| 9930 session18: debug cmd 0x3C/0x3D sets ctx+0x6C | 1098: BORK commands 0x40–0x43 toggle hashed dev/app properties into ctx+0x78/0x79; same mechanism, different IDs/offsets | **MECHANISM CONFIRMED, OFFSETS DIFFER** |
| 9930 session17: RSA verifier uses DigestInfo at 0x5D, hash at 0x6C | 1098 stock COD sig recovers as `00 01||FF*105||00||raw SHA1` (hash at offset 108 = 0x6C, but bytes 0x5D..0x6B are FF, no DigestInfo) | **DISCREPANCY — needs verifier strictness re-check (§4.6)** |

### 2.7 Answers to Task 1 questions

(a) **Is the secure formula the same on 1098?** Structure is `secure = A || B` with a 1-byte
hardware/hwinfo-derived flag OR a 1-byte property-derived flag, but the concrete 1098 formula is
`(ctx+0x70 != 0) || (ctx+0x78 != 0)` — **not** `(prop 0x32) || ctx+0x6C`.
(b) **ctx offset layout:** see §2.2 (JVM ctx vs module-signature ctx).
(c) **Can any software-visible path clear it?**
- Config property id 0x32 / NV tag 0x32: **NO** (time offset only).
- Hashed DEV/APP properties: **YES via BORK commands 0x41/0x43 → ctx+0x78/0x79 = 0** (if
  reachable), **but only if `ctx+0x70 == 0`**; if `ctx+0x70 != 0`, `secure` stays 1.
- Persistent NVS/config write to the hashed property: possible in principle via the same property
  API (`0x401c3e88`/`0x4024...`) but needs a write primitive; no path from normal UI/JavaLoader
  found. Debug commands are the only identified software toggle.
- Boot-time/loader property: `ctx+0x70` is written only at JVM init (`0x401a09e4`) from
  `RimGetDeviceHardwareInfo`; no other writer found in block 1 scan (STRB/B +0x70) except its own
  print. RAM patch of ctx/helper is possible only with an exploit and is non-persistent.
(d) **Where is the hardware-fuse read / does it force secure?**
The hardware/device-security value comes from `RimGetDeviceHardwareInfo` (import stub `0x404c3bcc`,
literal `0x49d8314b`), byte at struct offset 0x3c → `ctx+0x70 = (byte != 0)`. If nonzero,
`0x401a4e40` returns 1 unconditionally → **forces secure regardless of any property/debug
command**. Exact register/fuse read inside `0x49d8314b` is not resolved offline. Live 342 evidence
shows `secure == 1` on the retail handset (unsigned modules log `no sig from 0x...` from inside
`Ce_CodeSigning_verify`, which is only reachable when `secure != 0`); **which term supplies the 1
(`ctx+0x70` vs `ctx+0x78`) is UNTESTED** and is the key device read to perform.

---

## 3. SFI integrity / boot verifier analysis (Task 2)

### 3.1 1098 SFI top-level facts (VERIFIED, `sfi1098_integrity.py`)

- File size 0x41e6e44 (69,103,172 B), first 0x14 bytes CFP header (`7d79ab59 08000100 ...`),
  VA mapping block1 = file−0x14+0x40000000.
- **RIM header @file 0x200**: magic `0xc3d0e193`, size `0xf4`, ver `0x14`,
  module info `0x400f9a90`, `0x144`, `0x20`, `0x0a000000`, ptr `0x400f7d68`, flags `0xf`,
  key id `0x009c0033`, cert/key ptr `0x40680328`, `0x05012304`, record block offset `0x164`,
  len `0x68`, field `0x479ffffc`.
  (342 5.1.0.276 had module_info `0x400f9470`, keyid `0x009c001f`, ptr `0x40680370`; otherwise same
  layout per `CONCLUSIONS_2026-12-18.md`.)
- **Version/counts @0x2a8**: "5.1.0.705\0"; 0x2b4: `0x00170045`, 0x2b8: `0x000801a6`,
  0x2bc: `0x005c4798`, 0x2c0: `0x005c47d0`, 0x2c4: `0x005c47f0`, 0x2c8 `0x009c0033`,
  0x2cc `0x00010001`, 0x2d0 `0x05012304`.
  As four u16: `[0x0045=69, 0x0017=23, 0x01a6=422, 0x0008=8]`.
  (342: `[0x42=66, 0x17=23, 0x19a=410, 0x0c=12]` and pointers `0x5c46d8/0x5c4710/0x5c4730`.)
- **Code/load blocks** (`0xD7A82D1F`):
  - file 0x34: load `0x40000000`, entry `0x40000150`, code at 0x40 (block1 spans to file
    0x1c9f142; 29.0 MB; contains OSBL/JVM/native OS).
  - file 0x1c9f162 (VA load+0x20): load `0x49ad0000`, entry `0x49ad00e0`, code at 0x1c9f16e;
    image base file 0x1c9f142 (block2, Thumb-2 app/OS component).
- `.osbl_2m.bin`: sha256 `c7b50f06…a6e3d754236ac21c22`, size 2,097,152; equals
  `chevka_payload.bin @0x0c` (342 base) **100.00%** (2,097,152/2,097,152) and the 1098 SFI @0x14
  only **16.03%** (336,089/2,097,152). => **`.osbl_2m.bin` is a 342/5.1.0.276 OSBL slice, NOT
  1098 OSBL.** Do not use it for 1098 offsets/bytes.

### 3.2 Hash-record table (VERIFIED structure; hash function/coverage INFERRED)

- 32-byte records = 28-byte hash + u32 LE length (lengths 3..505, page units = 0x1000, inferred
  from sum ≈ file size; hash algorithm not identified — SHA-224/truncated SHA-256 candidates do
  not match simple file-start regions).
- Runs in 1098:
  - `0x5bd690..0x5c34b0`: **753 records** (sum lengths 194,025 pages = 795.6 MB if ×0x1000, so this
    larger run is not simply the SFI image; likely another dataset/table).
  - `0x5c34b0`: one record with length 0 (terminator/gap).
  - `0x5c34d0..0x5c5090`: **222 records**.
- Header pointers:
  - `0x5c47f0` = record index **153** of run 2 (record-aligned) → **exactly 69 records** to
    `0x5c5090` (count field low u16 = 69 matches); next u32 at `0x5c50ac` = `0xb6a887a9`
    (garbage → clean table end). Sum of 69 lengths = **16,691**; ×0x1000 = `0x4133000`
    (68,366,336 B = **98.93 %** of the 69,103,172 B file). Strongly suggests this is the
    boot/OS image hash table with 4 KiB granularity covering almost the whole SFI (excluding
    ~0.74 MB of headers/signatures/table area).
  - `0x5c47d0` = record index 152 of run 2 (one 32-byte entry immediately before the 69-table).
  - `0x5c4798` = record index 150 of run 2 **+8 bytes** (inside a record); exact meaning of this
    unaligned pointer and the 56-byte region `0x5c4798..0x5c47cf` is **UNRESOLVED** offline
    (prior note called it a probable 56-byte signature/root-hash blob; bytes here are record-like).
    Treat the root-hash/signature interpretation as INFERRED.

### 3.3 CFP signature records (VERIFIED classification)

Record format (from session11/29 + byte parse): tag at T, second tag at T−4, size at T−8, body at
T−4−size. All 18 records in 1098:

| body file offset | algorithm | signer string | non-0xFF bytes | state |
|---|---|---|---|---|
| 0x0f70866 | EC512 | (none) | 16/188 | **all-0xFF (unsigned)** |
| 0x0f70922 | EC256 | (none) | 16/188 | **all-0xFF (unsigned)** |
| 0x0f709de | RSA | (none) | 16/180 | **all-0xFF (unsigned)** |
| 0x3128596 | EC512 | (none) | 14/188 | **all-0xFF (unsigned)** |
| 0x3128652 | EC256 | (none) | 16/188 | **all-0xFF (unsigned)** |
| 0x312870e | RSA | (none) | 16/180 | **all-0xFF (unsigned)** |
| 0x31287c8 | EC512 | RIMOS-ECC-SHA512 / OSEH | 184/188 | SIGNED |
| 0x3128884 | EC256 | RIMOS-ECC-SHA256 / OSEL | 188/188 | SIGNED |
| 0x3128940 | RSA | RIMOSSA1 | 179/180 | SIGNED |
| 0x31b8e84 | EC512 | RIMOS-ECC-SHA512 / OSEH | 188/188 | SIGNED |
| 0x31b8f40 | EC256 | RIMOS-ECC-SHA256 / OSEL | 187/188 | SIGNED |
| 0x31b8ffc | RSA | RIMOSSA1 | 179/180 | SIGNED |
| 0x36c43bc | EC512 | RIMUMP-ECC-SHA512 / UMPH | 187/188 | SIGNED |
| 0x36c4478 | EC256 | RIMUMP-ECC-SHA256 / UMPL | 186/188 | SIGNED |
| 0x36c4534 | RSA | RIMUMP-RSA-1024 / UMP | 180/180 | SIGNED |
| 0x41e6bfc | EC512 | RIMOS-ECC-SHA512 / OSEH | 187/188 | SIGNED (EOF footer) |
| 0x41e6cb8 | EC256 | RIMOS-ECC-SHA256 / OSEL | 186/188 | SIGNED (EOF footer) |
| 0x41e6d74 | RSA | RIMOSSA1 | 179/180 | SIGNED (EOF footer) |

Facts/limits:
- 1098 contains **all-0xFF "not signed" signature records** in the same SFI alongside real
  signed records (consistent with the `SignedFileImage` "not signed = skip" gate in the host
  library/session11). Real signed sets exist at 0x3128…, 0x31b8…, 0x36c…, and EOF 0x41e6….
- Which exact byte spans each signed record covers (SFI header? OSBL hash table? AMSS?) is **not
  encoded visibly in the SFI** and is **UNTESTED**. Prior host-side Loader.exe verifier (`0x5e0f60`,
  session29) finds D7C82D1F/C6B71C0E tagged sections and runs RSA/ECC; BootROM verification is
  separate.
- **Boot chain verification is real and outside the patched code**: 5.1.0.276 live test patched
  `validate_code`, `hash_verify_loop`, `Ce_CodeSigning_verify`, secure-API gate with exact
  post-write CRC readback; device failed to boot (red LED, `0fca:0001`),
  `CONCLUSIONS_2026-12-18.md`. Therefore a verifier exists before/outside the patched functions
  (BootROM at `0xFFFE6A0C` or BootROM-provided SMEM callbacks; the SFI boot code calls BootROM via
  thunk, and OSBL normal boot at `0x40004094` calls getter `0x4000806c` → SMEM slot `0x4660530c`
  and jumps through ops[0]; this is the pluggable auth interface — normal boot is **not** literally
  "no verification call" as `USB_BOOTLOADER_ANALYSIS.md` claimed; that doc only saw no *direct* BL
  call to `boot_sec_elf_loader`).
- OSBL in 1098 contains `boot_hash_if.c`/`boot_auth_if.c`/`boot_sec_elf_loader.c` strings;
  getters/setters use SMEM slots `0x466052fc` (hash) and `0x4660530c` (auth), defaults objects at
  `0x466051dc`/`0x466051f0` (from literal pools in `0x40007e84..0x400080d0`). Actual ops tables are
  RAM/platform (likely BootROM-installed) and not in the SFI.

### 3.4 Parser edge-case hypotheses (testable vs not)

Prior live 5.1.0.276 results constrain several:
- **Simple count zeroing**: TESTED and **FAILED** on 5.1.0.276 (`COORD.md` 2026-12-18 "TEST A
  RESULT: FAILED": zeroed count field at SFI 0x2b4/group 0, device stayed `0fca:0001`; v10 also
  zeroed counts with code patches and failed). So "vacuous hash set by zeroing low count" is
  **REFUTED for PBL on 5.1.0.276**.
- **SFI code modification**: TESTED and failed (5.1.0.276).
- **Unsigned RAM loader (LDRAppend all-FF sigs)**: TESTED and failed (BootROM RAM path,
  `test_ldr_upload.py`).

Remaining 1098-specific edge hypotheses:

| # | Hypothesis | Offline testable? | Non-destructive readback? | Needs flash test? | Prior status / risk |
|---|---|---|---|---|---|
| E1 | Blank/alter 56-byte blob @0x5c4798 or 32-byte @0x5c47d0 (root hash/signature) causes skip/vacuous accept | Static structure yes; semantics no | Readback confirms bytes only | **YES** (1 flash cycle) | UNTESTED; medium risk (recover via stock autoloader) |
| E2 | Blank/alter the 69-record hash table @0x5c47f0 (or swap/reuse valid records) to cover modified code with another valid hash | Static record layout yes; verifier semantics no | Readback only | **YES** | UNTESTED; needs BootROM verifier or flash; medium-high risk |
| E3 | "Not signed" all-FF path for SFI: blank real RIMOS signature records (at 0x3128… / 0x41e6… / etc.) so `SignedFileImage`-style check treats SFI unsigned and skips | Presence of existing all-FF records yes (VERIFIED); skip logic on device UNKNOWN | Readback only | **YES** | UNTESTED for SFI; host Loader.exe had skip path, BootROM RAMLoader rejected all-FF LDRAppend; medium risk |
| E4 | Zero/change header counts @0x2b4 or ptrs @0x2bc.. to truncate/empty verification set | Static yes | Readback only | **YES** | Count-zero **already failed** on 5.1.0.276; 1098-specific combos untested; likely refuted by PBL |
| E5 | Arithmetic overflow in length/count (`pages=0/0xffffffff`, table end wrap) in BootROM parser | Needs BootROM code | No | Flash fuzz or BootROM dump | UNTESTED; cannot assess offline (BootROM at 0xFFFE6A0C not in SFI) |
| E6 | Duplicate/reordered hash records / reuse a valid record's hash for another block | Static layout possible | No | Flash test | UNTESTED; if table itself is authenticated by root hash/signature, fails; medium risk |
| E7 | Patch boot hash table + code so the *signed footprint* is unchanged (e.g., only data not covered by table) | Can map table coverage only if hash function known (not identified) | No | Flash test | UNTESTED; hash function unknown; hash table sums to 98.9% of file, so little uncovered space |

Non-destructive readback can only verify that the device currently matches stock SFI bytes/CRCs
and inspect the 1098 layout; it cannot decide any E1–E7. The only way to test E1/E2/E3/E4/E6 is a
flash cycle with one variable per test.

### 3.5 Recovery risk for 1098 flash tests

- Stock recovery image present: `9900M_PBr7.1.0_rel2940_PL5.1.0.705_A7.1.0.1098_Claro___Argentina.exe`
  (Windows autoloader). On 5.1.0.276 the analogous chevka autoloader recovered the device after each
  rejected SFI patch (red LED / `0fca:0001`).
- Linux NAND path (`bb_ldr_group.py`, DC/EE/FD/C0) is proven on the **342/5.1.0.276** handset, **not
  yet on a 1098 handset**; exact 1098 NAND block mapping must be validated before writing (and
  pre/post `DC` CRC checks kept). A bad block write outside the SFI image can brick the device; the
  known safe failure mode (modified SFI code) leaves the device in `0fca:0001` BootROM mode,
  recoverable via stock autoloader on Windows.
- Preconditions for any flash test: separate spare 1098 handset (user go-ahead), full stock
  restore image, backup/readback of target 1098 blocks, one variable per test, exact post-write
  CRC. Expected failure stops at `0fca:0001` (BootROM); do NOT touch BootROM/loader blocks.

---

## 4. Runtime verifier / unsigned-module assessment (Task 3)

### 4.1 Empirical fact and 1098 boundaries

- Observed on 342: unsigned `apps/reentry/prebuilt/reentry.cod` installed via JavaLoader and ran
  from UI (pure Java, references only public/unrestricted APIs; no autostart).
- 1098 verifier structure is the same family (addresses shifted ~0x950 from 5.1.0.276 where
  comparable):
  - `verifySigsBeforeLoad` @ `0x401ad728` (strings `verifySigsBeforeLoad failed` xref 0x401ad7e8,
    `invalid sig for 0x%x` xref 0x401ad82c).
  - CMM per-key wrapper @ `0x401ae2b4` (status bytes 0x31 no ctx, 0x32 verify failed),
    multi-key wrapper @ `0x401ae340`; key wrappers `0x401ae294` (key 0x33), `0x401ae3cc`
    (CTPC `0x43505443`), `0x401ae3f0` (RBA `0x414252`), `0x401b02d8` (RRT `0x545252`),
    `0x401b02fc` (`0x54545252`); all call `Ce_CodeSigning_verify 0x401adcb4`.
  - `Ce_CodeSigning_verify` rejects missing key with `"no sig from 0x%x"` and returns 0; CMM
    module admission still allows unsigned third-party module when the policy permits (string
    `"no sig from 0x33 or RBA or CTPC and 3rd party app install not allowed"` at file 0x506fd9 /
    VA 0x40506fc5; `"no sig from 0x33"` at file 0x506fb5 / VA 0x40506fa1) — **INFERRED same policy
    path as 342; live behavior confirmed only on 342**.
  - **Autostart/RRT**: AppManager Java gate (`missing RRT signature`) requires key `0x545252`
    (or 0x33) — from 9930 sessions 32/33/34 and 342 live logs; 1098 SFI itself has no Java-level
    "missing RRT" strings (they live in `net_rim_cldc`/AppManager COD, not in SFI).
  - **Link-time secure API gate** (**VERIFIED on 1098**):
    `0x401e7c4c` gate entry: `ldrh r2,[target_class+0x18]` (secureIndex) →
    `0x401d9728` (trampoline) → `b 0x401a1ec4` (auth_check).
    In `0x401a1ec4`: `r7=keyid(secureIndex)`, `r4=0`; loop calls `0x4019113c(r7, idx)`.
    `0x4019113c`: `obj=[0x47804b3c]`; if bit14 of `[obj+0x1f4]` == 0 returns NULL; otherwise
    `b 0x401d98b4`. In `0x401a1f08`: if lookup returns NULL (`movs r4,r0` zero) →
    `moveq r0,#1; beq return` = **GRANTED**.
    `0x401d98b4` scans authorization records; at `0x401d99cc`: `ldrh r3,[r0,#0xe]; cmpne r3,#0xff`
    → records with secureIndex 0xFF are skipped; mismatch skipped; no match → NULL.
    So **`secureIndex=255` resolves to no authorization record → GRANTED** (same as 342 reply).
  - **Native-method gate**: session35 reports COD compiler adds `RIMAPPSA2` requirement for native
    methods and unsigned native calls fault (`IllegalArgumentException` on 9930 session34). 1098
    has `"unable to find public key for module %d"` (file 0x1a1e30) and `"cannot reference"`
    (file 0x1a1e66, xref 0x401a1d90) in the same gate family; exact native-method enforcement on
    1098 is **UNTESTED** (no direct string; inferred from 9930 + compiler behavior).

### 4.2 COD signature coverage — cryptographic proof (VERIFIED, `cod_sig_verify_1098.py`)

- Stock `crypto_orig_sibs/net_rim_crypto-10.cod` (85,504 B = 44 header + 52,996 code + 31,784
  data + 680 sig). Record 0 at file 0x14b58: `[01 00][84 00][33 00 00 00][128-byte sig]`.
- Firmware key blob for key 0x33 at SFI VA **0x40506a35** (from wrapper `0x401ae294` r3),
  128-byte RSA-1024 modulus, n big-endian.
- `pow(sig,3,n)` (e=3) = `00 01 || FF×105 || 00 || SHA1(...)`; separator at offset 107,
  20-byte hash at offset **108 = 0x6C** = `15a2073f8ca1a33e27baa1da125fdce7b82dec4a`
  = **SHA1(file[0:0x14b58]) = SHA1(header + code + data)**.
- **Conclusion:** the COD signature covers the entire module content before the signature trailer,
  including the data section where class-def records and `secureIndex` live. Editing
  `secureIndex` in a stock module invalidates every signature record → rejected at load (live
  342 precedent: data-patched `net_rim_crypto-6..-9` cert edits → `0x6F`, event log
  `invalid sig for 0x33/...`; NOTES.md 2026-12-01). Stripping signatures lets the module load, but
  then it is unsigned and the link/native gates apply.
- **Open nuance (UNTESTED):** recovered padding contains **no ASN.1 DigestInfo** (raw SHA1 after
  105 FF bytes), whereas 9930 session17 described a strict DigestInfo compare at offset 0x5D.
  The 1098 verifier call `0x40235a7c` → `0x40260554` needs offline disassembly to confirm whether
  it enforces the exact `00 01 FF..FF 00` prefix or only checks the trailing hash/loose fields
  (Bleichenbacher e=3 relevance). Do not claim forgery feasibility until that comparison is read.

### 4.3 Runtime / loader weak-point hypotheses (ranked)

| Rank | Hypothesis | Evidence | Offline test now | Device test | Risk | Verdict |
|---|---|---|---|---|---|---|
| R1 | Read live JVM ctx flags (`*(0x47800348)+0x70/+0x78/+0x79`) to see whether `ctx+0x70` is 0 on 1098/342 | Static formula VERIFIED; value UNTESTED | Prepare read primitive/offsets for 342 exploit (known) and 1098 plan | Read 3 bytes via existing 342 browser/KGSL or 1098 exploit; also try JavaLoader eventlog for `JVM: secure` | Low (read-only) | **Highest-value test** |
| R2 | Use BORK debug commands 0x41/0x43 to clear hashed APP/DEV secure properties → `ctx+0x78/0x79=0`; if `ctx+0x70==0`, `secure=0` → unsigned accepted + NvStoreDump unlocked | Commands/tokens VERIFIED in 1098; BORK gate `0x401a4e88` returns 1 iff secure==0 OR (ctx+0x70==0 && ctx+0x78!=0) OR 1<=ctx+0x74<=0x63; reachability UNTESTED | Build exact 0x40..0x43 dispatcher test vectors / find BORK transport (JVM debug/JLBORK) offline from 1098 `0x40225830` handlers | On 1098/342: get BORK command path; issue 0x41/0x43; observe `ctx+0x78/79`, NvStoreDump 0x92/0x93, unsigned module RRT/test | Low–medium (property writes; restore via 0x40/0x42; reboot if RAM-only) | **Conditional on R1 ctx+0x70==0** |
| R3 | Patch system module `secureIndex`→255 in `net_rim_crypto`/`net_rim_cldc` keeping signatures | Gate logic VERIFIED; signature coverage VERIFIED (data signed) | None needed; static proof predicts 0x6F for kept sigs | On 342 (spare): load cldc_patched sigs-kept → expect 0x6F; recover stock | Medium (boot loop; JL reload recovery) | **Dead for kept sigs**; stripped-sigs variant still blocked by link/native gates (see below) |
| R4 | Full secureIndex=255 + strip sigs on `net_rim_cldc` + `net_rim_crypto` | 1098 gate grants 255; cldc has native methods (`RIMAPPSA2` gate); unsigned cldc references would need all its own classes 255 and native calls allowed | Offline can audit cldc secureIndex map/native methods from 1098 COD if available | On 342: 38-sib cldc + 12-sib crypto replacement; observe boot/VerifyError; recover via JL `backup_orig` | **High** (core modules erased; possible boot loop) | UNTESTED; likely blocked by native-method gate / unsigned module policy; low expected value |
| R5 | Module-store / cached verified flag manipulation | CMM re-verifies signatures at boot (342 docs); no persistent verified flag found; 1098 wrapper structure same | Scan 1098 for any cached sig flag writes in module store path? (status bytes are in-memory module desc) | Read-only memory inspection | Low | **Likely dead** (no persistent flag) |
| R6 | Signature reuse / cross-module / duplicate-key confusion | COD sig = SHA1(full content); real sig from another module rejected 0x6F (NOTES); duplicates cannot pass crypto; keyID mapping strict in `0x401adcb4` | Hash collision/e=3 comparison audit (§4.2) | None unless offline shows weakness | Low | **Dead** except potential verifier-padding bug if R7 finds one |
| R7 | 1098 COD RSA verifier comparison laxness (raw SHA1 padding, e=3) | Stock sig padding verified raw SHA1; comparison function `0x40260554` not yet disassembled | Disassemble `0x40235a7c/0x40260554` and check exact padding/prefix/hash comparison; test for Bleichenbacher e=3 conditions | If lax, forge test COD sig offline and install via JL (recover stock) | High if false positive; test COD harmless | **UNTESTED — do offline first** |
| R8 | Runtime patch of `Ce_CodeSigning_verify`/ctx/secure gate in RAM | Requires exploit (browser UAF/KGSL) and is per-boot; same primitive already used for RAM staging | Plan patch offsets for 1098 | Requires 1098 exploit foothold; not persistent | Medium | Non-persistent; equivalent to RAM staging |
| R9 | Bootstrap module exception (`bootstrap module not signed by RIM`, error 0x4d) | String/xref `0x401d47e0`; requires key 0x33 signature per session17 | Disassemble `0x401d47xx` caller path to confirm no unsigned bypass | None plausible | Low | Likely dead (key 0x33 enforced) |

**Why unsigned `reentry.cod` runs yet is not a signing bypass:** it is pure Java with only
unrestricted (secureIndex 255) references; module admission allows unsigned third-party installs
with `"no sig from 0x…"` warnings; running from UI bypasses the AppManager RRT autostart check.
It gains no privileged API, native method, RRT status, or autostart.

---

## 5. Tethered / loader / BootROM assessment (Task 4)

### 5.1 PSIRT 000036557 ("tethered jailbreak")

- Advisory (KB 36557 / support.blackberry.com article 000036557; first published 2014/2017,
  modified 2020): affected Qualcomm BBOS 7.1 and earlier incl. **9900/9930**; flaw "located in the
  bootloader of the BlackBerry kernel"; under specific conditions + physical USB access: load a
  modified kernel, persist changes, access data/hardware. No public exploit; CrackBerry effort
  "never amounted to anything".
- Cellebrite UFED 1.1.9.0 (Jan 2012) lead in `COORD.md`: extract signed bootloader from Desktop
  Software; write an unsigned bootloader that "piggybacks" on signed one in RAM; manipulate load
  addresses so unsigned code runs at signed BL's address; launch via "command number 8" in USB
  boot protocol; "Stack Changer" coordinates two bootloaders; OneNAND init matches 9900 flash.
  This is a **post-PBL RAMLoader-level** exploit (not a PBL signature-length bug).
- Status: **UNTESTED on 9900/1098**. Relevant known primitives: 9900 BootROM does accept signed
  LDRAppend and transition to `0fca:8001` RAMLoader (Linux upload tool proven); unsigned
  LDRAppend (all-FF sigs) is rejected by BootROM (device stays `0fca:0001`); BootROM mode has no
  arbitrary read/write/dump (only 3 responsive commands, memory leak 2–4 bytes string chunks,
  RAMLoader mode select rejected 0x09). 9900 never exposes bare Qualcomm EDL `05c6:9008`
  (all 4 keys × 2 USB orders tested → always RIM `0fca:0001`), so `USB_BOOTLOADER_ANALYSIS.md`'s
  dload 0x0B/0x12/0x14 route does not apply on 9900 as written.
- Genuinely untested: (a) two-bootloader piggyback / load-address overlap / "command 8" RAM
  handling in BootROM/LDRAppend; (b) exact BootROM signed-image check implementation; (c) whether
  LDRAppend/8001 has any hidden exec primitive (sock-2 histogram shows only FD/EE/queries/EF;
  opcodes 0xC0/0xDC/0xF3 undocumented, 0xDC writes two globals — no test of chaining).

### 5.2 Loader.exe RIM_CFP RAM commands + host-side verify skip

- From session29 (9930 `Loader.exe`, May 2015 build; 9900 autoloader exe here is compressed so not
  directly extracted):
  - Command set: `CMD_WRITE_RAM_SETUP → CMD_WRITE_RAM → CMD_WRITE_RAM_VERIFY → CMD_EXECUTE_RAM`,
    plus PING/READ_METRICS/EXIT/FRESHNESS_SEAL/PASSWORD/CHANGE_BPS/DEVICE_NUKE.
  - Host OS-verify decision at `0x5d22a0`: caller flag `[esp+0x810]` ("Skipping OS Signature
    verification as requested by caller") and mode value `3` ("Insecure mode, Skipping OS
    Signature verification") both skip **host-side** verifier `0x5e0f60`. Mode setter returns 3 on
    failure (permissive fallback).
  - Verifier `0x5e0f60` looks for tag magics `0xd7c82d1f` / `0xc6b71c0e`; bounds sections ≥0xb8 and
    ≥0x174; then RSA/ECC signature check.
- **Host-side skip does not remove device-side check**: device-side `WRITE_RAM_VERIFY` /
  `EXECUTE_RAM` response codes include `INVALID RAM IMAGE` / `MISSING WRITE RAM VERIFY`, and
  session30 says on-device OSBL auth is genuine (no build-time "insecure" switch analogous to
  host mode 3). Reaching the loader channel from Linux is blocked by the BbDevMgr channel layer
  (RIM Bypass/OpenChannel/BootImage handshake not reimplemented; session27). 9900-specific
  `Loader.exe` behavior is **UNTESTED offline** (must extract/install on Windows or uncompress the
  autoloader).
- Smallest offline discriminating experiment: **extract `Loader.exe` (and DeviceUpdate/RIM_CFP
  DLLs, if any) from the stock 1098 autoloader** and (1) locate the 0x5d22a0-equivalent
  verify/`mode==3` decision and RAM command handlers; (2) check whether `CMD_WRITE_RAM_SETUP` / `VERIFY`
  include any caller-supplied token/signature or rely solely on device-side verify; (3) compare
  with session29 9930 addresses/strings. If the 9900 loader has the same host-only skip, the only
  remaining question is device-side `WRITE_RAM_VERIFY`/`EXECUTE_RAM` behavior, which needs either a
  reachable RIM_CFP transport (BbDevMgr RE) or a BootROM/RAMLoader probe.

### 5.3 BootROM channel0 / RAMLoader state (known facts from repo logs)

- 9900 BootROM (`0fca:0001`): CFP framing `[type u16=0][size u16=len+8][cmd u8][mode u8][pktId u16][data]`.
  Only responsive commands: `0x07` SetMode (`RIM-BootLoader` accepted; `RIM-RAMLoader` rejected
  `0x09`), `0x0A` GetPasswordInfo (no password), `0x0B` leak (mode 0 returns echoed payload + up to
  ~4 bytes of "BootLoader" string; mode 2 crashes endpoint). Scan `0x20–0xFF` all response `0x00`
  ("not understood"); 0x00–0x1F others timeout/crash. GetVariable 0x05 returns 0x06/zero.
- Signed LDRAppend upload via BootLoader mode works from Linux (full image 180,784 B incl. 48 B
  tail; JUMP → `0fca:8001` RAMLoader). RAMLoader 8001 wire: channel packet + `u16 cmd` low byte
  semantics; observed erase 0xEE (48 B, block addresses), write 0xFD (16 KiB), queries
  0xB0/0xB4, 0xD9/0xC9, 0xBD/0xBE, 0xF4/0xF5, etc., 0x40C0/0x80EF; **no exec opcode found**.
- BootLoader mode (channel 1?) is accepted only in `0x0001` state after a RESET-negotiation chain
  (older notes); opening it just enables the LDRAppend upload path.

---

## 6. Ranked hypothesis table (overall)

| # | Hypothesis | Evidence (grade) | Offline test | Device test (1098/342) | Risk | Verdict |
|---|---|---|---|---|---|---|
| 1 | Live `ctx+0x70`/`ctx+0x78`/`ctx+0x79` values can be read; if `ctx+0x70==0`, clearing hashed DEV/APP property via BORK cmds 0x41/0x43 makes `secure=0` → unsigned modules fully accepted/unlock NVS | 1098 helper/formula/tokens/BORK cmds VERIFIED; live values UNTESTED | Build 342/1098 read offsets; model BORK transport | Read 3 bytes; issue 0x41/0x43; observe NvStoreDump/unsigned RRT | Low–med (recover reboot / restore 0x40/0x42) | **Top live hypothesis; conditional on ctx+0x70==0** |
| 2 | 1098 SECURE gate has the same behavior as 342 (prop 0x32 time offset; no prop effect on signing) | VERIFIED bytes 1098+342; live 342 time drift | Done | Optional confirm via read | None | **Confirmed/closed (NVS 0x32 dead)** |
| 3 | SFI root-hash/signature blobs (`0x5c4798` 56B, `0x5c47d0` 32B) or hash table/records can be tampered to bypass boot verifier (parser edge/vacuous/swap) | Structure VERIFIED; semantics UNKNOWN; count-zero failed on 5.1.0.276 | Static mapping only; hash algorithm unknown | Flash 1-variable tests on spare 1098 handset w/ autoloader recovery | Med–high (stuck 0001) | **UNTESTED; next flash candidates after R1** |
| 4 | Blank real RIMOS CFP sig records → "not signed" path skips boot verification | All-FF records exist in SFI VERIFIED; device skip UNTESTED; host skip exists | Parse / predict record positions | Flash test on spare handset | Med–high | **UNTESTED** |
| 5 | BootROM parser flaw (2014 PSIRT 000036557) in SFI/OS-image length/count/not-signed check | Advisory + Cellebrite RAMLoader lead; no BootROM code | Need BootROM dump/RE | BootROM/RAMLoader probes; tethered boot experiment | High | **UNTESTED (main unknown)** |
| 6 | Cellebrite RAMLoader piggyback (signed LDRAppend + unsigned overlay / command 8 / stack changer) | Historical description; signed LDRAppend upload works; unsigned rejected; no exec in 8001 | RE LDRAppend BootROM protocol; RE Loader.exe | BootROM/RAMLoader experiments on spare device | High | **UNTESTED; only real tethered route** |
| 7 | Loader.exe host verify skip (caller flag / mode=3) enables modified kernel | Host skip VERIFIED in 9930 Loader; device-side check remains; 9900 transport/loader untested | Extract/disasm 9900 Loader.exe from stock autoloader | Requires BbDevMgr channel RE + spare device | Med–high | **Insufficient alone; offline extract test next** |
| 8 | `secureIndex=255` data patch of cldc/crypto bypasses API gate | Gate behavior VERIFIED (1098); 255→grant VERIFIED; COD covers data VERIFIED → kept sigs rejected 0x6F | Static done | 342 spare test cldc sigs-kept → expect 0x6F; stripped variant full-group test | High (core module boot loop) | **Kept-sig variant DEAD; stripped variant UNTESTED/blocked by native gate** |
| 9 | Runtime verifier patching in RAM | Requires exploit; non-persistent | Adapt 1098 patch plan | After 1098 foothold | Medium | **Non-persistent (same as RAM staging)** |
| 10 | Runtime `e=3`/padding laxness in COD verifier allows signature forgery | Stock sig raw SHA1 padding VERIFIED; verifier compare code not audited; prior 9930 DigestInfo note conflicts | Disassemble `0x40260554`; test padding strictness | Only if offline shows lax check; harmless test COD | Low if strict | **Open offline audit (cheap)** |
| 11 | NVS property 0x32=0 disables signing | 1098 bytes show time offset; live 342 time drift | Done | None | None | **DEAD (refuted)** |
| 12 | Forged/re-signed COD / cross-module sig reuse / module-store flag | Strict crypto + full-content hash + re-verified at boot + live 0x6F tests | Done | None | None | **DEAD** |
| 13 | BootROM command fuzz / RAMLoader mode / Qualcomm EDL | BootROM only 3 cmds, scan exhausted, RAMLoader rejected, no QC EDL on 9900 | None | Only BootROM memory leak/tethered piggyback remains | Low | **DEAD as standalone** |
| 14 | Simple SFI code patch or count-zero | Live 5.1.0.276 rejected; Test A failed | Done | None | — | **DEAD (verified)** |

---

## 7. Next actions

### (i) Offline-doable now (no device)
1. **Disassemble `0x40235a7c` → `0x40260554`** (COD signature verification compare) and settle
   whether 1098 COD RSA checks enforce exact `00 01 FF..FF 00` + hash (strict) or only suffix
   (e=3 Bleichenbacher risk). Also re-check the 9930 session17 DigestInfo claim against this raw
   SHA1 padding; update `SIGNING_PATH`/`COD_VERIFIER_REVIEW` notes accordingly.
2. **Trace `RimGetDeviceHardwareInfo` target** by finding the component-2 module/section layout
   (or via a 1098 runtime read): document what byte 0x3c represents (fuse/security level).
3. **Model BORK/JLBORK transport** from 1098 block2 code: find the JVM debug/loader entry that
   invokes `0x40225830`/"BORK", check whether reachable from JavaLoader/JVMDebug/USB or only
   hidden screen; list exact packet required for commands 0x40–0x43. (No device write needed.)
4. **Audit native-method gate on 1098**: locate the 1098 equivalent of the `RIMAPPSA2` native
   call check in COD/VM (search for native routine table handling / `RIMAPPSA2` references in
   COD loader/profile), to decide R4 definitively offline.
5. **Extract the 9900 Loader.exe** from the stock 1098 autoloader (Windows/Wine or unpack
   InstallShield) and diff its RIM_CFP command/verify logic against session29 9930 notes; verify
   whether host skip and RAM commands match and whether any device-side signature token exists.
6. **Prepare 1098 flash test image set** (stock/hash-table/signature-blob variants) and exact
   NAND block mapping from `bb_ldr_group.py`, with pre/post DC CRC plan; do not flash until user
   go-ahead + spare 1098 handset.

### (ii) Device tests requiring a 1098 handset (or 342 surrogate for policy experiments)
Preconditions for all: separate spare handset, stock 1098 autoloader recovery ready, only one USB
agent, one variable per test, readback/CRC before+after, reversible.
1. **T1 — Read JVM ctx flags (preferred first):** read `*(0x47800348)+0x70,+0x78,+0x79` (1098) /
   `*(0x47800390)+0x70,+0x78,+0x79` (342) via existing 342 browser/KGSL exploit read or 1098
   exploit; also check event log for `"JVM: secure …"` lines. Observability: 3 raw bytes + log.
   Risk: read-only.
2. **T2 — BORK command test (only if T1 shows ctx+0x70==0, or to confirm ctx+0x70 dominates):**
   issue BORK commands `0x41`/`0x43` (and restores `0x40`/`0x42`) through the actual BORK
   transport; read back ctx+0x78/0x79 and property store; then test `NvStoreDump 0x92/0x93` or
   unsigned module RRT/key acceptance. Risk: low–medium (property writes; reboot/restore commands).
3. **T3 — COD verifier padding test (only if offline #1 finds laxness):** build harmless unsigned
   test COD with crafted signature per offline finding, install via JavaLoader on spare 342/1098,
   observe 0x6F vs accept; recover by erase. Risk: medium.
4. **T4 — SFI edge-case flash suite (only after T1/T2 and user go-ahead; one variable per cycle):**
   (a) blank root/56B+32B blobs; (b) blank real RIMOS records / footer; (c) table record swap/reuse;
   (d) count/pointer variations not already tested. Each cycle: pre/post DC CRC, boot result
   (8004 success vs red LED `0fca:0001`), restore stock group/autoloader. Risk: medium–high
   (boot reject → Windows autoloader recovery; brick risk non-zero).
5. **T5 — Tethered/BootROM observation (spare handset, read-only first):** re-run BootROM
   enumeration, try only known-safe leak/query opcodes, capture whether BootROM/LDRAppend exposes
   any new path on 1098; do not write until discriminated offline.

### (iii) Dead ends (with why)
- **NVS/property ID 0x32 = 0 → signing bypass**: it is a 64-bit tick/time offset on 9900
  (1098 bytes + live 342 time drift); not read by any signing gate.
- **Offline COD re-sign / forged signatures**: RSA-1024 strict verification, e=3 raw-SHA1
  PKCS#1 padding over full header+code+data; RIM private keys unavailable; random/dummy and
  cross-module real signatures rejected with 0x6F (live).
- **Patching system CODs (`secureIndex`, certs, code) with stale signatures**: full content
  (including data/classdefs) is signed; live cert-patch → `invalid sig`/0x6F. Stripping signatures
  yields unsigned modules blocked at link/native/autostart gates.
- **Plain SFI code patch / zeroing hash count**: live 5.1.0.276 rejected (red LED / `0fca:0001`).
- **Unsigned LDRAppend upload**: rejected by BootROM RAM-image verifier.
- **Qualcomm EDL (`05c6:9008`) dload dload unlock**: 9900 does not expose bare QC EDL; all key/USB
  order variants enumerate RIM `0fca:0001`.
- **BootROM command scan / RAMLoader mode**: only 3 BootROM commands; scan 0x00–0xFF exhausted;
  SetMode RAMLoader rejected 0x09; memory leak only leaks "BootLoader" bytes.
- **Host-side Loader.exe skip alone**: only skips the PC-side verifier; device-side
  `WRITE_RAM_VERIFY`/`EXECUTE_RAM` and OSBL auth still enforce; transport also unreachable from
  Linux without BbDevMgr channel RE.
- **NVS/module-store flags / `/store` file writes / BP3.cod**: no persistent verified flag
  (CMM re-verifies at boot); `/store/applications` COD not auto-loaded; autostart needs RRT.
- **Resource/timing**: one USB agent at a time; do not flash the working 342 phone or a 1098
  unit without explicit user go-ahead and stock recovery ready.

---

## 8. Deliverable files

- `sfi1098_strings.py` — string/ADR-xref map for signing/secure strings.
- `sfi1098_secure.py` — verified dump of secure init/helpers/gate, import stub name decode, ctx
  offsets, property tokens, BORK commands, 1098 link gate.
- `sfi1098_integrity.py` — header/counts/pointers, code/load blocks, hash-record runs, 69-record
  table stats, CFP signature record classification, `.osbl_2m.bin` comparison.
- `cod_sig_verify_1098.py` — cryptographic verification of stock 1098 COD signature with the
  1098 SFI key 0x33 blob; proves header+code+data coverage.
- `sfi_xref_1098.py`, `dis_1098.py`, `dis_342.py`, `find_callers_1098.py` — reusable disassembly /
  xref / caller helpers used for the evidence above.

Reproduction outputs observed (key numbers):
- `sfi1098_secure.py`: `ctx+0x70` from `RimGetDeviceHardwareInfo` +0x3c; `0x401a4e40` formula;
  `0x401ae134` gate; prop 0x32 consumer `0x401a2d60`; BORK cmds 0x40–0x43; link gate
  `0x401e7c4c→0x401a1ec4→0x4019113c→0x401d98b4`.
- `sfi1098_integrity.py`: counts `[0x45,0x17,0x1a6,0x8]`; p3=0x5c47f0 → 69 records, sum pages
  16691 (0x4133000 = 98.93 % of 69,103,172 B); 6 all-FF signature records + 12 signed records;
  `.osbl_2m.bin` = 100% chevka/342, 16.03% 1098.
- `cod_sig_verify_1098.py`: RSA-1024/e=3 recovered block `00 01 FF×105 00 ||
  SHA1(file[0:0x14b58])` matches `15a2073f8ca1a33e27baa1da125fdce7b82dec4a`.
