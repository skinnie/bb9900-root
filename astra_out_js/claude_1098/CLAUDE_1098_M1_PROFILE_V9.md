# 1098 M1 ECDHE-RSA/ECDSA Profile V9

**Date:** 2026-12-26
**Version:** 7.1.0.1098 — `net_rim_crypto-10`
**Author:** Claude (offline, read-only; no device, no `/tmp/opencode/web`, no staging)
**Status:** **NOT READY** — the data-section round-trip is built and **proven byte-identical**; the two required data patches are quantified with byte proof. One (fixups, +8 B) is surgical; the other (EC256R1 literal) forces a full relink. Per the V9 fallback clause, I deliver the byte proof + a staging/header-allocation proposal rather than silently growing `data_size` or shipping a fragile full relink. Handlers are emitted **together with** the chosen allocation (coupled), so they wait on that one decision.

New deliverables (mirrored to all 3 dirs):
- `opencode_work/claude_1098/data_roundtrip_1098.py` — verified COD-v6 data-section parser/serializer + `register_sites()`.
- `astra_out_js/CLAUDE_1098_V9_STATUS.md` — milestone status (watcher protocol).

---

## 1. Data-section round-trip — BUILT and PROVEN

`data_roundtrip_1098.py` parses and re-serializes all three routine-fixup tables and the no-op is **byte-identical**:

```
routineFixups:        count=70  bytes=1378  noop_identical=True
staticRoutineFixups:  count=58  bytes=1132  noop_identical=True
virtualRoutineFixups: count=183 bytes=3400  noop_identical=True
virtual table ends at data-rel 30060 (== classCodeFixups) : True
```

Verified COD-v6 encoding: data_start=53040, dataSize=31784 (+680 trailing signature gap). Fixup entry = `u16 count; per member (2-byte aligned): 8-byte AdvancedMemberRef; varint byteLen; byteLen bytes of delta-coded LEB128 (little) use-site offsets`. **Use-site offset = invokevirtual operand offset** (opcode `01` at offset−1); confirmed by all 12 `readByte` (member 31) sites landing on native `01 ff`.

## 2. Patch budget — byte proof

### 2a. Fixup registration — SURGICAL, +8 bytes
Registering a realistic `cave_ske` read set (readByte×3 @ member 31, readFully×2 @ member 58, read×1 @ member 32) grows `virtualRoutineFixups` by **8 bytes total** (deltas are relative, so new sites clustered in the cave cost ≈1–2 B each). This edit:
- shifts only the tables **after** `virtualRoutineFixups` (`classCodeFixups`…`moduleOrNative`), whose base offsets live in the mini-header and are updatable;
- is safe because **no data-internal reference points into the fixup tables** (they reference *out* to code + the pool, never in).

So the fixup patch is clean except that it adds 8 bytes → section would be 31792 > 31784.

### 2b. EC256R1 literal — FULL RELINK (not surgical)
`"EC256R1"` is absent from crypto-10's pool (V8). The identifier/string pool is at **data-rel 13942**, *before* the classref/typelist/member tables. Growing it shifts every structure after it, and the data section contains **19351 identifier refs + 27178 typelist refs + 3518 classref refs** as absolute offsets that would all need rewriting. That is a full data-section relink, not a page-patch — byte proof that size-neutral surgical insertion is impossible.

`net_rim_crypto` *does* hold `"EC256R1"` (×4), but only inside `SoftwareECCryptoToken`/`OIDs` self-test & curve-data internals — there is **no** no-arg public factory returning the P-256 `ECCryptoSystem`, so the `ECCryptoSystem.<init>(String)` arg must still be supplied by crypto-10.

## 3. Staging / header-allocation proposal (fallback deliverable)

**No in-place slack exists.** The 680-byte trailing gap is **high-entropy (662/680 non-zero) = the COD signature**, not reusable padding — writing into it corrupts the signature and would force re-signing. Inside the loaded data section the only zero-runs ≥9 B are at data-rel `0x27` (13 B) and `0xe9` (11 B), both in the header/descriptor region (not pool free slots). So **neither** the +8 B fixup growth **nor** the EC256R1 literal can be absorbed size-neutrally in place; both need a genuine allocation decision that Main/staging owns.

**Fixups (+8 B):** the edit itself is surgical (§2a), but the 8 extra bytes must come from a `dataSize` growth of 31784→31792 **plus re-sign** (the bytes land where the signature now sits). Flagged for Main — it changes `dataSize` and invalidates the current signature.

**EC256R1 — three options, in order of preference:**
1. **Build-time relink + re-sign (recommended):** staging adds the literal to the pool, relinks the data section (rewriting the 19351+27178+3518 internal offsets) and re-signs once at image-build time — not a device page-patch. `data_roundtrip_1098.py` is the parse/serialize basis; a full every-structure serializer is the remaining offline work.
2. **Reclaim an unused pool entry:** a full reference-coverage scan (cross-ref every identifier/string offset against all 19351 nm/name refs) may reveal a genuinely-unreferenced ≥9 B entry to overwrite in place (size-neutral, no re-sign). *Not yet run — a bounded offline follow-up.*
3. **Runtime curve-name construction:** build the 7-char `"EC256R1"` `String` in cave code (char[]/`String.<init>`) — avoids the pool patch but adds cross-module `String` fixup sites (more fixup registration) and still needs re-sign for the fixup growth. Heaviest.

**Chosen pending Main's call.** Every option changes `dataSize` and/or the signature, so per the V9 fallback I stop here rather than pick silently. Option 2 is the only potential size-neutral path and is the recommended next offline investigation.

## 4. Handlers — coupled to the allocation (not yet emitted as final bytes)
Relocatable parts are ready (writers via `invokestatic_lib` TLSNoCopy mod0a `0x7112`/`0x712c`; EC calls via V7/V8 `_lib` tokens). The read sites and the EC256R1 `ldc` are symbolic (`@@READ_SITE_n@@`, `@@EC256R1_LDC@@`) because their final values are the output of the §3 allocation, and the task requires emitting handlers **together with** the data patch and validating final placement. Emitting final bytes now would bake in unresolved offsets — refused per "mark READY only when validated / don't leave inferred tokens unflagged."

Handler logic specified (ready to assemble once §3 is fixed): `cave_ske` ECDHE SKE parser (curve_type/named_curve/point via registered reads → `new ECPublicKey(curve,point)`; return `0x289d`); `clientKeyExchange` EC path (ECKeyPair→65-byte point via writers + `generateSharedSecret`→pre-master; RSA path preserved; WTLS cave `0xbe69`); `cave_ext` SNI (hostname getter via one registered read + TLSNoCopy writers; return `0x1fe4`).

## 5. Carried forward (still valid, 33/33)
cave_ext 148 B @0x3f71; cave_keyex_tls/ssl 53 B; cave_ccs 25 B; `ishr 0x764a`; verifyCert bypass+cave `0x3f70`; clientHello splice `0x1f9a`→`0x3f71`; keyex `0x2f`; EC ordinals 30/33/34/35/42; cke→WTLS `0xbe69`.

## 6. Exact remaining blockers (byte evidence in §2–§3)
1. **Allocation decision (Main):** approve the +8 B `dataSize` bump for fixups, and pick an EC256R1 option (1/2/3).
2. Then: finish the full-structure data serializer (if option 1), assemble `cave_ske`/`clientKeyExchange`/`cave_ext`-SNI with resolved read-sites + `ldc`, and run `validate_m1_1098_v9.py` over data re-parse + every handler.

**END**

---

## V9 — MAIN UPDATE 1 results (2026-12-26 ~01:40 UTC)

Directive: do the size-neutral routes first; no `dataSize` change / re-sign / Option 1/3 without Main.

### Part 3 (bonus) — relocatable static reads FOUND
`net_rim_crypto-9` (mod 0x0a) `TLSUtilities` exposes **static public final** helpers callable via
`invokestatic_lib` (relocatable, no fixup needed):
`readIntegerTwoBytes(DataBuffer)→int`, `readIntegerThreeBytes(DataBuffer)→int` (and the write pair).
→ the ECDHE SKE **named_curve (2 bytes)** read uses `readIntegerTwoBytes` with **zero** fixup growth.
No static single-byte / byte[] reader exists, so curve_type, point-length and the point still need
virtual reads → handled by Part 1.

### Part 1 — dead-site repoint PROVEN size-neutral (0 bytes growth, dataSize stays 31784)
M1 offers only C027 / C023 / 0x003C (**no DHE**), so `serverKeyExchange`'s DH arm (0x25d0..) is dead.
Its DataBuffer reads are all registered in `virtualRoutineFixups`:
- member **59 `readUnsignedByte`**: 8 dead sites (operands 0x25d2,0x25d8,0x25ed,0x25f3,0x260c,0x2613,0x265e,0x2679)
- member **58 `readFully`**: 4 dead sites (operands 0x25e8,0x2607,0x2628,0x26a2)

cave_ske needs only 2×readUnsignedByte (curve_type, point-length) + 1×readFully (point) = 3 of these.
**Proof:** repointing dead 0x25d2 → cave 0x3f80 in member 59 leaves the entry byteLen **identical**
(69 B canonical, diff 0) and re-decodes to the intended set. LEB128 permits non-canonical continuation
padding, so any entry's byteLen can be held exactly constant regardless of the new offset. Mechanism in
`data_roundtrip_1098.py` (`register`/pad). So the entire fixup requirement is met size-neutrally.

### Part 2 — EC256R1 literal: two size-neutral routes (neither yet emitted)
crypto-10's identifier pool is **IdDecoding-encoded** (not ASCII); `"EC256R1"` absent (confirmed).
- **Route (a) reclaim a dead pool slot:** needs the DataBytes/identifier table parse (base + IdDecoding
  entry lengths) to find a genuinely-unreferenced entry ≥ encoded `"EC256R1"` to overwrite in place.
- **Route (b) runtime String build in cave (RECOMMENDED):** crypto-10 imports `java.lang` (ModId 0x1),
  String/StringBuffer. Build `"EC256R1"` in cave code via inline `bipush` + relocatable `_lib`
  String/StringBuffer construction → **no data patch at all** (parallels the fixup solution). Needs the
  `java.lang.String`/`StringBuffer` `_lib` tokens (rout offsets) from `net_rim_cldc`.

Neither route is proven impossible; route (b) likely removes the EC256R1 data patch entirely. Pending
one more sub-parse (cldc String tokens for (b), or the IdDecoding pool parse for (a)).

### Net status after Update 1
Fixup side **fully solved size-neutrally** (Parts 1+3, byte-proven). EC256R1 reduced to one bounded
sub-parse (route b recommended). No `dataSize`/signature change. Handlers still coupled to the EC256R1
route choice → not emitted as final bytes yet. **NOT READY**; re-arming watcher for Main.
