# M2 V7 Stage A pre-ClientHello failure — offline diagnosis (2026-12-26)

Worker: Claude M2 (background, offline/read-only). Images: `/tmp/opencode/code_patched_cur.bin`
(M1, works on device) and `/tmp/opencode/code_candidate_v7.bin` (= M1 + 28 patches). All byte
facts verified against those two images with `coddis`.

## TL;DR

The candidate **overwrites live method bodies that were assumed dead**. The clearest proven
case is the **readGcmOpen placement at 0x2605 with its 14-byte header written at 0x25f7**: unlike
readGcmTag (whose header @0x7235 is a clean method header), **0x25f7 is NOT a method boundary** —
it is inside the tail of a live `class13` (SSLCipherSuites) method, and the header write clobbers
that method's last `return` path + exception table. Several `class18` method bodies used by the
write/read handlers (findDHKeyPair@0x54be, checkForDH@0x539d, checkCertificateType@0x5303, and a
method@0x55b3) also still have **live callers that M2 did not neutralize**.

A corrupted cipher-suite-class method that runs while the stack builds the ClientHello
cipher-suite list (or during `class13`/`class27` `<clinit>`) throws, the handshake is torn down,
and the record layer emits a valid warning `close_notify` — exactly the observed wire trace. The
write path itself is **not** the bug (proven below), consistent with the fact that close_notify
*is* written successfully.

## What was ruled OUT (with evidence)

1. **Write path / ClientHello record write — SAFE.** Trampoline @0x5df9 → RegionC @0x54be. For a
   plaintext record (`fld28.getIVSize()!=4`) RegionC reproduces the original bytes exactly and
   resumes at 0x5dfd:
   - `cand[0x54c7:0x54cb] = 41 3a 33 09` == `m1[0x5df9:0x5dfd] = 41 3a 33 09` (aload_2; iload_3; aload_9).
   - `goto_w` @0x54cb → 0x5dfd (correct resume). if_icmpeq→GCM only when getIVSize==4 (never for
     plaintext=0 or CBC=16). The device writes a valid close_notify **through this same path**,
     empirically proving write()+RegionC works.
2. **checkCipherSuite relocation — CORRECT.** `cand[0x548f]=0e a2 2f fe` = enter; goto_w → 0x52c0;
   and `cand[0x52c0:0x52d9]` is byte-identical to M1's original cave `m1[0x5140:0x5159]`
   (the generic i2s membership loop, internal relative branches preserved). Suite validation is intact.
3. **getPriority @0x741d / verifyPriorities @0x73c0 — bytes intact** (byte-identical to M1; the
   Stage-A priority array is still M1 `{C027,C023,003C,002F}`). readGcmTag's body ends at 0x7398,
   below both, so their bytes are untouched.
4. **V7 keyex cave — correct for non-GCM suites.** Trampoline @0x70d6 `a2 4e 03` → cave @0x7425;
   cave `goto_w` targets verified = 0x7103 / 0x7103 / **0x70da** (not the orphan 0x70d9=00). Normal
   suites fall through to M1's cases @0x70da → map.get. Resolves C027/C023/003C/C02F/C02B→id1.
5. **Method-table desync by changed codesize — DISPROVEN.** Walking class27 by codesize from
   0x7235 hits garbage at 0x72ae in M1 *itself* (which works on device), so BBVM does not locate
   methods by linear codesize walking; the header codesize edits do not shift other methods.

## PROVEN corruptions of live code (the actual defects)

### A. readGcmOpen @0x2605 is mis-placed INSIDE a live class13 method (primary, pre-ClientHello suspect)
- readGcmTag's header @0x7235 is a **clean** method header in M1:
  `9b2d 2159 1f57 6b00 1100 01 05 02 05` → name 0x2d9b, proto 0x5921, ret 0x571f(void), **cs=107**,
  parm=2. So 0x7243 (addCipherSuite, 107B) is a real method boundary.
- readGcmOpen's "header" @0x25f7 is **garbage** in M1: `1e01 c802 1bf9 581f 5746 19 80 0b 31` →
  ret 0xf91b, cs 8024, ml 128. **0x25f7 is not a header** — it is mid-instruction in the tail of a
  live class13 method (entry near 0x25b8; a 2-boolean selector that returns one of four static
  objects). The 14-byte header write corrupts that method's 4th return path and exception table:
  - `m1  [0x25f6:0x2605] = dc 1e 01 c8 02 | 1b | f9 58 1f 57 46 19 80 0b 31`
    (invokestaticqc_lib routine 0x02c8; `areturn`; `f9` end-marker; exception table)
  - `cand[0x25f6:0x2605] = dc 1e 01 d7 5f | 23 57 b2 00 19 00 00 15 03 08`
    → routine id changed 0x02c8→0x5fd7 (wrong call) and `areturn`(1b)→`iconst_0`(23): the path no
    longer returns and falls into readGcmOpen's body.
- If this class13 method is reached while enumerating/validating cipher suites for the ClientHello,
  or during class13 `<clinit>`, it throws → ClientHello is never assembled.
- Note: this means the "0x2605, 252B dead region" (MAIN UPDATE 5) was mis-identified; it is not a
  standalone dead method the way 0x7243 is.

### B. class18 handler regions still have live callers M2 did not neutralize (latent; post-ServerHello)
Live `invokestatic` (cls=0x12) callers into bodies overwritten by the write/read handlers,
present in the working M1 image:
- findDHKeyPair **0x54be** ← 0x3f00 ; method **0x55b3** (inside write RegionC) ← 0x3bd1, 0x3c4b, 0x3e30
- checkForDH **0x539d** ← 0x3c37, 0x3cef
- checkCertificateType **0x5303** ← 0x3bb3, 0x3c17, 0x3ccf

Only verifyCert's caller (@0x3573, GHASH region) was skipped; the above four were not. Context at
every call site is `invokestatic … ; ifeq` (boolean cert-type / DH checks) — i.e. **server
certificate / DH processing, post-ServerHello**. So these cannot be the *pre-ClientHello* cause,
but they are real crashes that would hit as soon as a server responds, once ClientHello is fixed.

## Why close_notify is emitted but no ClientHello reaches the wire
ClientHello is *constructed* (suite list from class13/class27, extensions) before it is handed to
`SSLRecordProtocol.write`. A throw inside a corrupted cipher-suite-class method (finding A, or an
overran class27 method in 0x72ae..0x7397) happens during construction, so no ClientHello record is
ever built. The abort/teardown then sends a warning `close_notify`, which is a tiny plaintext alert
record written through the write path that this analysis proved byte-safe for plaintext — hence
"close_notify works, ClientHello never appears." The warning (not fatal) level is consistent with a
graceful library-level abort rather than a record-layer crash.

## Minimal fix / decisive device test (ranked, loss-free for Stage A)
Stage A never negotiates GCM, so the GCM read/write **handler bodies and crypto methods are never
executed**; the only patches Stage A needs are the gating trampolines (which already reproduce M1).
So the handler bodies can be reverted to M1 bytes without losing any Stage-A behavior, isolating the
bug.

**Test 1 (do first) — revert the READ-handler group to M1 bytes and re-stage:**
- `0x25f7..0x2604` (readGcmOpen header) → M1 `1e 01 c8 02 1b f9 58 1f 57 46 19 80 0b 31`
- `0x2605..0x26b6` (readGcmOpen body) → M1 bytes
- `0x7235..0x7242` (readGcmTag header) → M1 `9b 2d 21 59 1f 57 6b 00 11 00 01 05 02 05`
- `0x7243..0x7397` (readGcmTag body) → M1 bytes
- `0x596f..0x5971` (read trampoline) → M1 `45 33 08`
- `0x5303..0x532a` (read splice cave) → M1 bytes
If ClientHello now flows, finding A (the class13 0x2605 corruption) is confirmed as the cause.

**Test 2 (if Test 1 still fails) — also revert the WRITE-handler group:**
- `0x5d07..0x5d14` write header → M1 ; `0x5df9..0x5dfb` → M1 `41 3a 33` ;
  `0x54be..0x5601` and `0x539d..0x53fd` → M1 bytes.

**Permanent fix:** do not place a repurposed method where there is no clean method header.
- readGcmOpen must move off 0x2605 to a region that begins a real method (clean header at
  code-14, like readGcmTag's 0x7235), confirmed dead via the class method-dispatch table — not by
  "looks unused."
- For every repurposed body (0x7243 class27; 0x54be/0x539d/0x5303 class18), confirm the method and
  **all methods its new length overruns** are truly unreferenced *including vtable/invokevirtual*,
  and neutralize any caller (as was done for verifyCert @0x3573). readGcmTag at 0x7243 (341B)
  overruns addCipherSuite (107B) plus the methods in 0x72ae..0x7397 — those must be confirmed dead.

## Additional device facts that would make this conclusive offline
The remaining uncertainty is purely execution *timing*/reachability, because method dispatch here is
by an external descriptor table, not inline-walkable offline:
1. The `class13`/`class27`/`class18` method dispatch tables (method slot → code offset, and which
   are instance vs static), so each repurposed offset's live/dead status and callers can be proven.
   This is the single most useful artifact.
2. Or simply the result of **Test 1** above — it decides A vs the write-group in one device run.
3. Confirmation of whether the stack calls any `class13`/`class27` method (e.g. getKeyExchange/
   getSupported-style selectors) while building the ClientHello vs only after ServerHello.
