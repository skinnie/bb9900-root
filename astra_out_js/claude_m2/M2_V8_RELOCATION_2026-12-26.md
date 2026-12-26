# M2 V8 relocation design — move GCM handlers off live methods (offline)

Date 2026-12-26. Owner: Claude M2 (background worker). Offline/read-only; no device, no live template edits.

## 1. Device ground truth (why this task exists)
The device-passing Stage-A template (`stage_cipher_m2_safe.js`, active hash
`ceb25c0320f5370f…b64420f`; S290 all probes 200: SNI 8443 / plain 8445 / EC-RSA 8464 / EC-ECDSA 8465)
**retains M2 patches #0-4, #9-13, #16-19, #24-27** and **omits #5-8, #14-15, #20-21, #22-23**.
The omitted groups overwrite **live** `SSLCipherSuites`/`TLSCipherSuites` methods and cause a
pre-ClientHello abort. The retained repurposings (verifyCert, checkCertificateType, checkForDH,
findDHKeyPair, method@0x55b3, routing switch-bodies, getPriority nop pad) are therefore the only
**device-proven-dead** regions.

### Keyex cave fix folded in (was a real v7 bug)
v7 emitted the keyex if_icmpne as `94 05` at 0x7430/0x743e. BBVM's 8-bit branch offset is relative to
the **operand** byte, and the fall-through to skip is bipush(2)+goto_w(3)=5 B, so the offset must be
**6**, not 5 (`94 05` landed inside the goto_w). Corrected to `94 06`; `m2_handlers.build_keyex_gcm_cave`
now emits it. The corrected candidate (all 28 patches) hashes to **code sha256 283834221ebe0da0…**,
matching the device-referenced manifest SHA `283834221ebe0da0…d5bf6ced5f80`.

## 2. 342 method-boundary map of affected regions (decoded from stock, header = body−14)
| method | hdr | body | csz | class / name | liveness | evidence |
|---|---|---|---|---|---|---|
| addCipherSuite | 0x2701 | 0x270f | 107 | SSLCipherSuites (0x2d9b) | **LIVE** | overwrite(connstate) → abort |
| removeCipherSuite | 0x2782 | 0x2790 | 75 | SSLCipherSuites (0x0e87) | **LIVE** | overwrite(CTR) → abort |
| (0x2908) | 0x27fd | 0x280b | 106 | SSLCipherSuites | **LIVE** | live suite API |
| getSupported body | – | 0x2605 | – | SSLCipherSuites | **LIVE** | 0x2605 interior of live method (hdr@0x25f7 is garbage) |
| addCipherSuite | 0x7235 | 0x7243 | 107 | TLSCipherSuites (0x2d9b) | **LIVE** | overwrite(readGcmTag) → abort |
| removeCipherSuite | 0x72b6 | 0x72c4 | 75 | TLSCipherSuites | **LIVE** | live |
| (0x2908) | 0x7345 | 0x7353 | 105 | TLSCipherSuites | **LIVE** | live |
| verifyPriorities | 0x73c0 | 0x73ce | 70 | TLSCipherSuites (0x2a77) | **LIVE** | validated byte-identical |
| getPriority | 0x7414 | 0x7422 | – | TLSCipherSuites | **LIVE** | Stage B edits its DATA array only |
| verifyCert | 0x5122 | 0x5130 | 383 | SSLHandshakeUtilities (0x2a3f) | **DEAD** | GHASH #13 + caller-skip #9; passed |
| checkCertificateType | 0x52f5 | 0x5303 | 72 | …(0x2b79) | **DEAD** | read-splice #25; passed |
| serverAcceptsCertChain | 0x5359 | 0x5367 | 40 | …(0x2986) | **UNVERIFIED** | neighbour, never overwritten |
| checkForDH | 0x538f | 0x539d | 38 | …(0x2ba0) | **DEAD** | output-half #19; passed |
| findDHKeyPair | 0x54b0 | 0x54be | 209 | …(0x26d3) | **DEAD** | crypto-half #18; passed |
| (0x2d19) | 0x55a5 | 0x55b3 | 87 | …(0x2d19) | **DEAD** | crypto-half #18 spill (0x54be+324=0x5602); passed |
| (0x0f10) | 0x560a | 0x5618 | 26 | …(0x0f10) | **UNVERIFIED** | beyond 0x5602; not reached |
| (0x2af8) | 0x5648 | 0x5656 | 227 | …(0x2af8) | **UNVERIFIED** | neighbour; not reached |
| getConnState switch dead bodies | – | 0x6e96 | 186 | TLSCipherSuites | **DEAD** | routing #0-2; passed |
| getPriority nop pad | – | 0x7425 | 48 | — | **DEAD** | keyex cave #27; passed |

## 3. Automated overlap table (m2_overlap_audit.py over current candidate)
```
OVERLAP TABLE for code_candidate_v7.bin:
   #      off  len  verdict    tag / live-method
   0 0x006e96   33  ok DEAD     routing:gcm_params
   1 0x006eb7   20  ok DEAD     routing:cave1
   2 0x006ecb   20  ok DEAD     routing:cave2
   3 0x006e94    2  ok DEAD     switch-default
   4 0x00704f    2  ok DEAD     switch-default
   5 0x002701   61  XX LIVE     connstate:write-cave  [SSLCipherSuites.addCipherSuite]
   6 0x00273e   61  XX LIVE     connstate:read-cave  [SSLCipherSuites.addCipherSuite]
   7 0x0023ef    3  ok DEAD     connstate:write-tramp
   8 0x0022d9    3  ok DEAD     connstate:read-tramp
   9 0x003573    4  ok DEAD     verifyCert-caller-skip
  10 0x0052c0   25  ok DEAD     ccs-cave-reloc
  11 0x00548f    4  ok DEAD     ccs-trampoline
  12 0x005122   14  ok DEAD     verifyCert-header(GHASH:3arg/void,ml12,ms6)
  13 0x005130  238  ok DEAD     crypto-method:GHASH@0x5130
  14 0x002782   14  XX LIVE     removeCipherSuite-header(CTR:3arg/void,ml10,ms5)  [SSLCipherSuites.removeCipherSuite]
  15 0x002790  112  XX LIVE     crypto-method:CTR@0x2790  [SSLCipherSuites.removeCipherSuite]
  16 0x005d07   14  ok DEAD     write-header(maxLocals28,maxStack8)
  17 0x005df9    3  ok DEAD     write-trampoline->RegionC(goto_w)
  18 0x0054be  324  ok DEAD     write-handler-crypto-half@RegionC
  19 0x00539d   97  ok DEAD     write-handler-output-half@RegionB
  20 0x007235   14  XX LIVE     addCipherSuite-header(readGcmTag:3arg/void)  [TLSCipherSuites.addCipherSuite]
  21 0x007243  341  XX LIVE     read-handler:readGcmTag@0x7243  [TLSCipherSuites.addCipherSuite]
  22 0x0025f7   14  ok DEAD     getSupported-header(readGcmOpen:3arg/int)
  23 0x002605  178  XX LIVE     read-handler:readGcmOpen@0x2605  [SSLCipherSuites.getSupported/body]
  24 0x00596f    3  ok DEAD     read-trampoline->splice(goto_w)
  25 0x005303   40  ok DEAD     read-splice-test-cave@0x5303
  26 0x0070d6    3  ok DEAD     keyex-trampoline->cave(goto_w)
  27 0x007425   35  ok DEAD     keyex-gcm-cave@0x7425(C02F/C02B->0x2f)

LIVE-METHOD-OVERLAP: 7 patch(es) overwrite live methods:
  - #5 connstate:write-cave @0x2701+61 OVERLAPS LIVE SSLCipherSuites.addCipherSuite
  - #6 connstate:read-cave @0x273e+61 OVERLAPS LIVE SSLCipherSuites.addCipherSuite
  - #14 removeCipherSuite-header(CTR:3arg/void,ml10,ms5) @0x2782+14 OVERLAPS LIVE SSLCipherSuites.removeCipherSuite
  - #15 crypto-method:CTR@0x2790 @0x2790+112 OVERLAPS LIVE SSLCipherSuites.removeCipherSuite
  - #20 addCipherSuite-header(readGcmTag:3arg/void) @0x7235+14 OVERLAPS LIVE TLSCipherSuites.addCipherSuite
  - #21 read-handler:readGcmTag@0x7243 @0x7243+341 OVERLAPS LIVE TLSCipherSuites.addCipherSuite
  - #23 read-handler:readGcmOpen@0x2605 @0x2605+178 OVERLAPS LIVE SSLCipherSuites.getSupported/body
```

## 4. Proven-dead budget vs relocation need
- **Proven-dead P5 cluster** 0x5122..0x560a = **1256 B** (one contiguous span once repacked).
- Must stay in P5 (goto_w-reached, same-page): write-crypto 324 + write-output 97 + ccs 25 + read-splice 40 + GHASH(hdr+body) 252 = **738 B** → leftover **518 B**.
- Static-invoke handlers to relocate (currently in LIVE methods): CTR 126 + readGcmOpen 192 + readGcmTag 355 = **673 B**.
- **518 < 673 → P5 overflows by 155 B.** P7 proven-dead leftovers: routing switch-body 0x6edf..0x6f50 = 113 B (holds CTR *body* 112 B but not +14 hdr); keyex pad tail 13 B. Neither closes 155 B.
- Closing it needs the UNVERIFIED cluster neighbours **method@0x5648 (227 B)** and/or **@0x560a (26 B)** / serverAcceptsCertChain (40 B) to be confirmed dead (+253 B → fits with margin).
- **Connstate caves (122 B) require P2 space** (goto_w from the live-`getConnectionState` gate trampolines @0x22d9/0x23ef, same 0x2000 page). **No device-proven-dead region exists in P2.**

## 5. Relocation plan (ready to emit once §6 is resolved)
Repack the whole proven-dead P5 cluster 0x5122..0x560a contiguously:
GHASH(hdr@0x5122,body 252) · CTR(hdr+body 126) · readGcmOpen(hdr+body 192) · read-splice(40) · ccs(25) · write-output(97) · write-crypto(324) = 1056 B, then readGcmTag(hdr+body 355) needs the 0x5648 region. Update call tokens: CTR `07 0d 90 27`→new rout; readGcmTag `07 1b 43 72`→new rout; readGcmOpen `07 0d 05 26`→new rout; keep GHASH `07 12 30 51`. Retarget the write-output half's CTR call and read-splice's readGcmOpen call to the new routs. Connstate: unresolved (see §6).

## 6. BLOCKERS — need device-side input from Main (do not guess dead-ness)
1. **P2 proven-dead region ≥122 B** for the connstate write/read caves (or approval to convert the
   `getConnectionState` gate from goto_w-cave to an `invokestatic` cross-page helper — a redesign that
   itself needs a device pass). Without this, full GCM cannot be wired into the record layer.
2. **Dead-ness confirmation** for cluster neighbours **method@0x5648 (0x2af8, 227 B)**, **@0x560a (0x0f10, 26 B)**,
   **serverAcceptsCertChain (0x5367, 40 B)** to close the 155 B P5 overflow for readGcmTag. A one-shot device
   probe overwriting them with `0xcc` and re-running S290 would settle it (as the prior patches did for the proven set).

## 7. Deliverables status
- ✅ Keyex `9406` fix in `m2_handlers.py`; corrected candidate reproduces device SHA `283834221ebe0da0`.
- ✅ `m2_overlap_audit.py` — branch-target + live-method-overlap checks + overlap table (above).
- ✅ Method-boundary map + proven-dead inventory + packing plan (this doc).
- ⛔ `code_candidate_v8.bin` (full relocated GCM) — **blocked** on §6; not emitted (would require guessing dead-ness, the exact cause of the regression).
- ⏸ v8 validator / staging segment list — follow once §6 regions are confirmed; emission is mechanical thereafter.
