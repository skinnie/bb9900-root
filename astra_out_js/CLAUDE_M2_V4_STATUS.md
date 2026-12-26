# M2 GCM V4 status (Claude, offline)

**2026-12-26T01:42:19Z** — state: IN PROGRESS (NOT READY). No overnight auto-loop armed.

## Done this pass (byte-final, validated offline)
- AES-call BLOCKER RESOLVED: AESEncryptorEngine (crypto-1 class3) `encrypt` @0x06e6,
  parm=5, called directly via `invokenonvirtual_lib 04 03 e6 06 05` (no vtable slot).
  Confirmed from net_rim_crypto-1_342_aes_classes.json + disasm (header parm=5).
- GHASH inlined (gfmul folded into loop): self-contained, 227 B, 300 random vectors
  == reference, stack/CF maxStack=6 maxLocals=12 cf_errors=0. (m2_gcm_routines.build_ghash_inlined)
- CTR: 154 B, already real AES call; NIST TC2/3/4 + TLS-record still green.

## Files
- m2_gcm_routines.py (build_ghash_inlined; AES confirmed), m2_validate.py (green),
  m2_splice_v3.py (conn-state), m2_patch_image.py (--emit-v3), code_candidate_v3.bin.

## Remaining to byte-final full M2 (needs Main module-table facts and/or device)
1. Crypto-method packaging: fit ghash(227) as verifyCert @0x5130 3-arg/void
   (ghash(H,data,out) writing Y into out[], via arraylength for dlen) — needs the
   3-arg proto confirmed (verifyCert proto=0x5fd7 is 3-arg). CTR (154) needs either a
   2nd dead callable entry (ghash+ctr=381B fit in 0x5130..0x52bf but need an entry
   pointing at 0x5130+227) OR inline into handlers (read region 228B is ~6B too tight
   for ctr+framing). Need: one more proven-unused class18/class13 static entry + token,
   or a proto token with the handler arg contract.
2. Record handlers @0x539d (read) / @0x54be (write): framing/AAD/tag/seq/decrypt-verify
   bytecode + SSLRecordProtocol buffer/stream/seq field offsets (write: seq=fld4,
   out=fld24.write slot5, 13B AAD @0x5d76 known; read side needs more field RE) +
   record-method trampolines in P5. Integrated path NOT execution-validatable offline.
3. Header patches for the repurposed methods depend on final body sizes.

## Blockers / asks for Main
- A 2nd proven-dead class18/class13 static entry (+ header/token) for CTR, or confirm
  inlining CTR into handlers with read-region relief.
- Proto/type-list tokens for any non-3-arg handler contract.
- Device execution validation of the record stream/buffer path.

## Next
Package ghash as the 3-arg crypto method + compute its header once the CTR-entry
decision is made; then assemble handlers. Awaiting Main input (no auto-loop).

---
**2026-12-26T01:42:19Z update:** GHASH packaged as the byte-final 3-arg/void crypto method
(build_ghash_method, 238B) at verifyCert 0x5130; header patched
`3f2ad75f1f57ee001900000c0306` (codesize=238, attrs=0x0019, nsm=0, maxLocals=12,
parm=3, maxStack=6); fits 0x5130..0x521d (< M1 cave 0x52c0). Validated 150 vectors,
stack/CF 6/12/0. Emitted dormant in code_candidate_v4.bin (14 patches; +header +body
on V3). Decodes clean in-place. Still NOT READY: CTR needs a 2nd dead callable entry
(recommend a 0-ref class13 getSupported* method in P2 0x2649..0x2701, callable
cross-page via `07 0d <lo><hi>` since P2 is scanned) OR inline (write handler 332B
fits; read handler 228B ~16B tight); then record handlers @0x539d/0x54be framing +
read-side field offsets + P5 trampolines + their header patches. Integrated path
needs device validation.
