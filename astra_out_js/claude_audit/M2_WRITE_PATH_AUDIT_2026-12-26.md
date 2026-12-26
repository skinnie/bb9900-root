# M2 V7 write-path + pre-ClientHello reachability audit (342)

**Auditor:** Claude audit session (forked, offline/read-only). **Date:** 2026-12-26.
**Images:** `/tmp/opencode/code_patched_cur.bin` (M1, works) vs `/tmp/opencode/code_candidate_v7.bin`
(M1+28 patches, fails). Disassembly cross-checked against `/tmp/opencode/dis_*_*.txt` and the
`coddec` `RoutineLocal`/`AttributeCode` sources.

---

## Verdict (root cause FOUND)

**The failure is not in the write handler. It is a method-header off-by-5 corruption.** Four M2
patches rewrite a *14-byte* method header at `code_start − 14`, but the target methods carry a
*9-byte compact* header at `code_start − 9`. Writing 14 bytes therefore starts **5 bytes too early**
and overruns the tail of the *previous* method.

Patch **#23** (header for `SSLCipherSuites.getSupportedCipherSuitesNoAnonymous` @0x2605) overruns into
the live body of **`SSLCipherSuites.getSupportedCipherSuites` @0x25b8**, overwriting its final
`invokestaticqc_lib` operand and — critically — its `areturn` at **0x25fb (`1b` → `23` iconst_0)**.
That method (or its identically-corrupted neighbour) is called while the handshake builds the
ClientHello cipher-suite list, so it throws before any ClientHello bytes are flushed. The stack then
emits a `close_notify` — exactly the observed wire behaviour.

Patches #15 and #21 have the same off-by-5 overrun (into inter-method stackmap/padding — lower but
nonzero risk at class-load verification). Patches #13 and #17 declare 14-byte windows too, but their
extra 5 bytes happened to equal the baseline, so they cause **no** corruption.

---

## 1. Write trampoline / handler CBC path — EQUIVALENT (no defect)

- Trampoline #18 `@0x5df9 413a33 → a2c4f6` = `goto_w 0x54be`. Stock 0x5df9 was `aload_2; iload_3;
  aload 9` feeding the plaintext record write at 0x5dfd.
- Handler entry `@0x54be`: `aload_0; getfield 28(_currentWrite); invokevirtual_short slot12
  (getIVSize); bipush 4; if_icmpeq 0x54ce`. Non-GCM (IVSize≠4, incl. plaintext/CBC) path at 0x54c7:
  `aload_2; iload_3; aload 9; goto_w 0x5dfd` — **byte-identical** to the three stock instructions it
  replaced, rejoining at 0x5dfd. Verified by disassembly.
- Header #17 `@0x5d07` (write(), code start 0x5d15, genuine 14-byte header): only two bytes differ,
  both legitimate header fields — `+11 maxLocals 0x0e→0x1c (14→28)`, `+13 maxStack 0x06→0x08 (6→8)`.
  No spill (the other 12 bytes are unchanged, i.e. already the header). `maxLocals 28` covers the
  handler's top local slot `0x1a` (26); `maxStack 8` is adequate for the observed depth. OK.
- Conclusion: a plaintext record (ClientHello **and** close_notify) takes the CBC fast-path and is
  written correctly. **The write path cannot be the reason ClientHello fails but close_notify
  succeeds** — both use this same path. The failure is upstream, in ClientHello construction.

## 2. The method-header format (why the off-by-5 happens)

`coddec` `RoutineLocal.read` (verified in source):
```
boolean flag1 = readUnsignedByte() > 1;
int _offsetHeader_ = super._offset - (flag1 ? 9 : 14);   // code start is fixed; header precedes it
```
A method with `maxStack≤3, maxLocals≤3, parms≤3, weight≤253, attrs≤255, nstackmaps≤3` is stored with
the **compact 9-byte** header (one packed `nlps/locals/parms/stack` byte); otherwise a **full 14-byte**
header. The code-start offset is fixed by the class routine table, so **header size cannot be changed
in place** — a 9-byte-header method has only 9 bytes of header before its code; the 5 bytes before
that belong to the previous method.

The four GCM host methods are tiny accessors/stubs → compact (9-byte) headers. Proof for #23:
baseline `getSupportedCipherSuites` executes `… dc 1e 01 c8 02` (`invokestaticqc_lib`) at 0x25f6 and
`1b` (`areturn`) at **0x25fb**; `getSupportedCipherSuitesNoAnonymous` code starts at 0x2605. The only
room for its header is **0x25fc..0x2604 = 9 bytes**. So its header is 9-byte, and `code_start−14 =
0x25f7` is *inside the previous method*.

## 3. Exact corruption per patch (baseline → V7)

First-changed byte vs the declared 14-byte window start (`code_start−14`); real header = last 9 bytes
(start +5):

| Patch | Method (host) | Window | First change | Spill below header (+0..+4) | Effect |
|------|----------------|--------|--------------|------------------------------|--------|
| #23 | getSuppNoAnon @0x2605 | 0x25f7..0x2604 | **+2 (0x25f9)** | **0x25f9,fa,fb = live code of getSupportedCipherSuites** | **`areturn`(0x25fb)→`iconst_0`; call operand `c802`→`d75f`. Method runs off its end.** |
| #21 | host @0x7243 | 0x7235..0x7242 | +2 (0x7237) | 0x7237,38,39 (post-return padding/stackmap) | load-verify / stackmap risk |
| #15 | removeCipherSuite @0x2790 | 0x2782..0x278f | +2 (0x2784) | 0x2784,85 (post-return padding/stackmap) | load-verify / stackmap risk |
| #13 | host @0x5130 | 0x5122..0x512f | +6 (0x5128) | none (0x5122..27 unchanged) | **no corruption (benign)** |
| #17 | write @0x5d15 | 0x5d07..0x5d14 | +11 | none | **no corruption (benign)** |

Witness bytes for #23 (0x25f0 window):
```
BASE 25f0: 02 1b 6d0d2f00  dc 1e01c802  1b | f9 58 1f 57 46 19 80 0b 31 | dd(2605)
V7   25f0: 02 1b 6d0d2f00  dc 1e01 d75f 23 | 57 b2 00 19 00 00 15 03 08 | 0e(2605)
                                   ^^^^ ^^   getSupportedCipherSuites: operand + areturn destroyed
```

## 4. Why ClientHello never reaches the wire, but close_notify does

ClientHello construction calls the handshake's `getRawCipherSuites`/`getCipherSuites`
(TLS: @0x882a/@0x87ec, both `invokestatic 071b1d74`; SSL: @0x492f/@0x48f1, `invokestatic 070dd628`)
to serialise the offered suite list **into** the ClientHello before it is flushed. That resolves to
the `SSLCipherSuites.getSupportedCipherSuites*` accessor cluster (0x25b8 / 0x2605) — exactly where
patch #23 lands. When the accessor runs:
- if the live accessor is `getSupportedCipherSuites`, it hits the corrupted call operand then falls
  past its destroyed `areturn` into `getSupportedCipherSuitesNoAnonymous`'s (also rewritten) header
  bytes decoded as code → verify/exec fault;
- if the live accessor is `getSupportedCipherSuitesNoAnonymous`, its body is the `readGcmOpen` GCM
  cave (patch #24) and its header is malformed → fault.

Either way the exception unwinds **during** `clientHello()`, so no ClientHello record is ever written;
the connection teardown emits the plaintext `close_notify` (`15 03 03 00 02 01 00`) through the
intact CBC write path. This matches the capture precisely, and matches "M1 works" (M1 lacks these
four header rewrites).

No vtable/clinit/lazy-load speculation is needed: the corrupted methods are invoked by a **direct
static call on the ClientHello build path**.

## 5. Minimal fix + confirmation test

**Root problem:** the GCM caves need large frames (locals≈26, stack≈8) that cannot be encoded in a
compact 9-byte header, and the host methods are **not dead** on the client path. You cannot convert a
compact-header method to a full-header one with a same-size in-place patch (the code-start offset is
fixed; the 5 extra header bytes belong to the previous method).

**Confirming device test (fast, isolates the cause):** revert **only** patches #23 and #24 (restore
`getSupportedCipherSuitesNoAnonymous` @0x25f7..0x2648 and the 5 spilled bytes 0x25f9..0x25fb to the
M1 baseline) and re-flash V7. Prediction: ClientHello flows again (GCM stays dormant/disabled). If it
does, extend the revert to #21/#22 and #15/#16. This is Stage-A-safe because GCM is not advertised, so
no GCM cave body needs to execute.

**Proper fix:** re-home the four GCM caves (`readGcmOpen`, `readGcmTag`, `CTR`, `GHASH`) out of
compact-header accessor methods into hosts that (a) are genuinely dead on the TLS/SSL client path and
(b) **already have a full 14-byte header** — verify each candidate by checking that the 14 bytes
before its `code_start` are not live code of the preceding method (i.e. the predecessor's `return`/
`areturn` sits at `code_start−15` or earlier, and `readUnsignedByte(code_start−14) ≤ 1` so the VM
parses a full header). The write-handler region (0x54be / 0x539d, inside `writeClientCertificate`,
full header, not reached pre-ServerHello) is the model to copy. Do **not** reuse any
`SSLCipherSuites`/`TLSCipherSuites` suite-enumeration method as a cave home.

## 6. Device facts still needed (not offline-resolvable)

1. Which exact accessor the 342 TLS1.2 ClientHello resolves `071b1d74` to (`getSupportedCipherSuites`
   vs `…NoAnonymous`) — nice-to-have; the fix covers both.
2. Whether patch #21/#15's 3-byte overrun into the post-return stackmap/padding regions
   (0x7237–39, 0x2784–85) trips class-load verification independently of #23 — test by the staged
   reverts in §5.
3. Confirmation that the re-homed cave hosts chosen in §5 are never invoked before/at ClientHello on
   the device (static call-graph + one device smoke test).

---
*Offline/read-only. No git-tracked file modified; this report is the only new file. No device/staging
contact.*
