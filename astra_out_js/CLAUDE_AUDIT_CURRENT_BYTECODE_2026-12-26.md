# Independent semantic audit — current 1098 M1 + 342 M2 V7 offline artifacts

**Auditor:** Claude #3 (offline, read-only; no phone/live staging/device; no git push).
**Date:** 2026-12-26. **Repo:** `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`.
**Method:** re-derived every patch from stock bytes with an independent disassembly/parse of
`crypto_orig_sibs/net_rim_crypto-10.cod` and `/tmp/opencode/code_patched_cur.bin`; cross-checked
tokens against the live modules; did not rely on prior reports except to locate sites.

---

## Executive summary — BUGS FOUND (severity-ordered)

The `cave_ext` 2-/3-byte malformation named in this task's brief **is already fixed** in the working
tree (MAIN UPDATE 13 / `emit_ext.py` + `ext_bytesim.py`); I re-verified the fix byte-for-byte (see
Confirmed-good #1). The patch sets otherwise reproduce exactly and pass their validators
(1098 61/61; 342 V7 all-passed). Remaining findings:

| # | Sev | Area | Finding |
|---|-----|------|---------|
| 1 | **HIGH (1098)** | cave_cke routing | `003C` (RSA keyex) is normalized to id 1 and CKE key 1 is rerouted to the EC `cave_cke`. If a server selects `003C` (or any genuine RSA suite at id 1), ClientKeyExchange sends an EC point and dereferences a null `field7` → NPE / handshake failure. |
| 2 | **MED (1098)** | cave_ext reneg | cave_ext always writes an **empty** renegotiation_info and ignores stock `field24`/`field25`. Correct for an initial ClientHello; **wrong on a renegotiation** (empty reneg_info on a renegotiating ClientHello → server MUST abort). |
| 3 | **MED (1098)** | data patch reachability | The size-neutral fixup repoint cannibalizes SKE `readUnsignedByte`/`readFully` sites at `0x25d0` (tableswitch arm for keyex-ids 5–9,11). Safe **only if** no offered suite yields those ids. The validator checks net-zero table size, **not** reachability. Unverified for 1098. |
| 4 | LOW (1098) | SNI | cave_ext writes no `server_name`. Modern SNI-only servers return the default vhost cert. Masked today by the `0x3f70` trust-bypass, but the app may talk to the wrong vhost. Known pending item. |
| 5 | LOW (1098) | maxStack bump | `getKeyExchangeAlgorithm` maxStack `0x16→0x17`: `0x16`=22 already exceeds the cave's peak 3, so the bump is unnecessary (benign). Either the field isn't maxStack, or it is and 22 is spurious — worth one confirmation. |

No **new** correctness bug found in 342 M2 V7 (see §B). Finding #1 is specific to **1098**; the
analogous 342 risk is **not** present because the 342 V7 keyex cave normalizes only C02F/C02B and
leaves C027/C023/003C on their device-verified M1 path (confirmed in the patch bytes, §B.3).

---

## A. 1098 Phase-1 patch image / caves

Reproduced `patch_image_1098.apply()` on fresh stock `net_rim_crypto-10.cod` (85504 B):
size-neutral (.cod 85504 / code 52996 / data 31784), all 14 byte-prechecks pass, all 4 fixup tables
net-zero, `validate_m1_1098.py` → **PASS 61 / FAIL 0**. Patched hashes (deterministic):
code `630afb02…`, data `dc8893ed…`.

### Finding 1 (HIGH) — RSA suite `003C` routed into the EC ClientKeyExchange cave
Evidence (independent disassembly, code-section offsets):

- `emit_keyex_1098.py`: `SUITES = [0xC027, 0xC023, 0x003C]`, each normalized to lookup key `0x01`
  → `MAP[0x01]=Byte(1)` → **keyex-id 1**.
- CKE dispatch `lookupswitch_short @0x6fc3` on the keyex-id: stock `key 1 → 0x6fe0` (RSA arm).
  Patch `0x6fc8 1800→5400` repoints **key 1 → 0x701c**; `0x701c b9ffff→a24c4e` = `goto_w cave_cke`.
  I decoded the live switch: `pairs=[(1,0x6fe0),(2,0x6fe0),(c,0x701c),(d,0x701c),(10,0x701c),(11,0x701c)]`,
  and after patch key 1's displacement `0x54` → `0x6fc8+0x54 = 0x701c`. Confirmed.
- `cave_cke` (0xbe69) reads the server EC key from `this.field7` (`getfield7; checkcast ECPublicKey;
  generateSharedSecret(...)`). `field7` is written **only** by `cave_ske`, which runs **only** on a
  ServerKeyExchange. RSA suites (`003C`, and `0x2f`/`0x35`) send **no** ServerKeyExchange → `field7`
  is null → `checkcast`/`generateSharedSecret` → NPE; and even if non-null, an EC point is sent to an
  RSA server. Handshake fails.

Why it is wrong: `003C` = `TLS_RSA_WITH_AES_128_CBC_SHA256` is an **RSA** key exchange, not ECDHE.
Folding it into the ECDHE id-1 class is only safe while the server never selects it. The 1098
offered-suite priority is still pending RE (no getPriority patch in M1 yet), so this cannot currently
be ruled out.

Minimal fix (any one):
1. Drop `0x003C` from `emit_keyex_1098.SUITES` (it is not ECDHE); let it keep stock keyex handling.
2. Or ensure the 1098 getPriority list offers **only** C027/C023 (no RSA suites) — the 342 Stage-B
   approach, which drops 003C/002F.
3. Or add a suite discriminator at the top of `cave_cke` so a real RSA id-1 CKE falls back to the
   stock RSA arm at `0x6fe0`.

Note the 342 M2 path already does the conservative thing (§B.3) — 1098 should match it.

### Finding 2 (MED) — cave_ext renegotiation_info is unconditionally empty
Stock extension writer (`0x1f9a..0x1fe3`, which the splice replaces) was conditional: `if field24==0
→ goto 0x1fe4` (send **no** extensions), else write `renegotiation_info` carrying `field25` (the saved
`verify_data`) with outer length `len+5`. cave_ext (reached by `goto_w` from the `0x1f9a` splice,
`671893→a2d61f` → 0x3f71, returning to 0x1fe4) **unconditionally** writes a fixed 29-byte block whose
reneg_info payload is always the empty `00`. For an **initial** ClientHello this is correct and in fact
required. For a **renegotiation** handshake it is a protocol violation (RFC 5746: a renegotiating
client MUST send its stored `verify_data`; an empty value makes a compliant server abort). Low
blast-radius for first-connect flows; flag as a residual for any session-renegotiation path.

### Finding 3 (MED) — data-patch dead-site reachability is assumed, not proven
`data_roundtrip_1098._VRT_GROUPS` removes member59 `readUnsignedByte` sites
`0x25d2,0x25d8,0x25ed,0x25f3` and member58 `readFully` site `0x25e8`, re-adding them at the cave
(`0x4007,0x400d,0x4013,0x4019,0x4024`). Those donor sites sit at/after `0x25d0`, which is the SKE
`tableswitch` target for keyex-ids **5,6,7,8,9,11** (I decoded the switch: targets[5..9],[11] = 0x25d0).
If any offered suite resolves to one of those ids, `0x25d0` is live and its `01 ff ff 01/02`
placeholders are now **unregistered** → unresolved virtual call → crash. The member52/53 write donors
(`0xacdd,0xafd4,0xc330`) and classref donors (`0xacd0,0xad78,0xae9e`) are in `WTLSRecordProtocol`,
dead on a non-WTLS device — those are safe. The 0x25xx (SKE/DH) donors are the live risk. The
validator confirms table size and that the cave sites are registered, but **never** proves `0x25d0`
is unreachable. Minimal test: enumerate the 1098 offered cipher suites → their keyex-ids via the
(TLS+SSL) maps; assert none ∈ {2,3,4,5,6,7,8,9,10,11} that route to a cannibalized DH arm (342
device-verified the equivalent; 1098 not yet).

### Confirmed-good (1098), with evidence
1. **cave_ext wire format is correct (the reported bug is fixed).** `emit_ext.EXT` =
   `ff01 0001 00 | 000a 0004 0002 0017 | 000d 0006 0004 0401 0403 | 000b 0002 01 00` = 29 B, written as
   `w2(29)` + an exact byte-tiling (one `writeIntegerThreeBytes` fixes odd parity, rest
   `writeIntegerTwoBytes`). I hand-checked every length field: reneg ext_len 1; supported_groups
   ext_len 4 (list 2 + secp256r1 0x0017); signature_algorithms ext_len 6 (list 4 + 0401 rsa_sha256 +
   0403 ecdsa_sha256); ec_point_formats ext_len 2 (list 1 + uncompressed 0). `ext_bytesim.simulate()`
   reconstructs the exact bytes and `parse_extensions()` consumes them to EOF — re-ran: 4 well-formed
   extensions, all spot-checks PASS. The old malformation (outer 29 vs body 35 from treating a 3-byte
   writer as 1 byte) is gone. SNI absent by design (Finding 4).
2. **ClientHello framing is self-consistent.** No extensions-length is written before the splice; the
   cave's `w2(29)` is the sole extensions_length; the 3-byte handshake length and record length are
   backpatched at `this.write` (`de75`, slot 29 @0x1fe6). No stale precomputed length. The splice
   byte `a2 d6 1f @0x1f9a` resolves to 0x3f71; cave tail `goto_w → 0x1fe4` verified.
3. **Extension advertisement matches the EC machinery.** secp256r1 (0x0017) == the `EC256R1` curve
   built in cave_ske/cave_cke; sig_algs cover ECDHE_RSA (0401) and ECDHE_ECDSA (0403). Coherent.
4. **Key-exchange caves (TLS/SSL) are sound for the ECDHE suites.** `i2s`-then-`iipush(signed short)`
   matches the base method's suite comparison (C027 → 0xFFFFC027 both sides). Caves re-do the direct
   `getstatic` (6d155e00 / 6d072100, not fixup-backed) and `goto_w` to the live `map.get` tail
   (0x5f1a / 0x13e6) leaving `[MAP,key]` at depth 2 — peak 3, CFI clean.
5. **SKE tableswitch repoint is correctly scoped.** `0x2480 1600→851b` moves **only** targets[1]
   (id 1) → 0x4005 (cave_ske); ids 3,4 keep 0x2496. Real RSA id-1 sends no SKE, so the id-1 SKE arm
   is EC-only (correct) — this is the dual of Finding 1 but is safe for SKE (RSA has no SKE).
6. **cave_ske fixup sites are byte-exact.** readUnsignedByte operands land at 0x4007/0x400d/0x4013/
   0x4019, readFully at 0x4024 (base 0x4005) — matches the data-patch adds exactly.
7. **cave_ccs is a correct sign-extension fix of `checkCipherSuite`.** It copies the stock membership
   loop and inserts `i2s` (0x72) after `iaload` so stored `int[]` suite ids (0x0000C027) compare equal
   to the `i2s`-normalized query (0xFFFFC027); without it 0xC0xx suites would never match. Self-contained
   (`ireturn` in-frame), peak 2, CFI clean.
8. **getCipherSuites patch `0x764a 8a→8c` is a genuine bug fix.** `0x8a=ishl`, `0x8c=ishr`. The loop
   writes the high byte of a 16-bit suite id as `(suite << 8)` then `i2b` — which yields 0 for the high
   byte. `ishr` makes it `(suite >> 8)`, the correct high byte (low byte path `i2b` unchanged). Needed
   for the 0xC0xx suites.
9. **Header bumps consistent with cave peaks:** SKE maxStack 7→8 (peak 8); CKE maxStack 2→9 (peak 9),
   maxLocals 5→7 (cave uses slot 6). I re-derived stock clientKeyExchange peak = 2 and locals = 5, so
   `0x6faa=02`/`0x6fa8=05` as maxStack/maxLocals is coherent and the bumps are right.
10. **Size-neutral + net-zero** proven independently: .cod 85504; routineFixups 1378 /
    staticRoutineFixups 1132 / virtualRoutineFixups 3400 (ends at classCodeFixups 30060) /
    classCodeFixups 1116, all unchanged; every cave donor site registered.

---

## B. 342 M2 V7 candidate

- `code_candidate_v7.bin` == `/tmp/opencode/code_candidate_v7.bin` == emitter output, sha256
  `042653e1…` (reproduced). Base code `89e9b7b6…`, base data `372e2d34…` match the manifest.
  `m2_validate_v7.py` → **ALL PASSED** (reproducible 28-patch emit; blobs decode; live/keyex preserved;
  CBC byte-exact & dormant; keyex resolved vs image map; NIST + split-read crypto by execution;
  Stage-B in-place size-neutral). `data_gcm_enabled.bin` sha256 `36cf169e…`.

### B.1 Stage-B enablement data patch (`m2_gcm_enable_patch.json`)
In-place 16-byte overwrite of the priority `int[4]` @data `0x378`:
`{C027,C023,003C,002F} → {C02F,C02B,C027,C023}` (little-endian int32, verified). Data stays 36780 B,
reversible, no header/signature change. **Consequence worth noting:** Stage B **drops the RSA suites
003C/002F** and offers only ECDHE (GCM C02F/C02B + CBC C027/C023). This is exactly the mitigation
Finding 1 recommends for 1098 — on 342 there is no RSA suite left to mis-route.

### B.2 Dormancy
Stage A (code v7 + M1 data): GCM paths gated by `getIVLength==4` and priority, so M1 CBC behavior is
byte-exact; validator [3][4] confirm live `verifyPriorities/getPriority` and CBC resume points
byte-identical and the M1 priority `int[4]` still dormant.

### B.3 Keyex cave is conservative (no RSA mis-route) — confirmed in bytes
`routing:cave1` new bytes `4072 252fc0 910b 4072 252bc0 9104 a28a00 a2cdff` decode as:
`aload_1; i2s; sipush 0xC02F; if_icmpeq +…; aload_1; i2s; sipush 0xC02B; if_icmpeq +…; goto_w
(normalize→0x2f); goto_w (M1 cases @0x70da)`. Only **C02F/C02B** are matched; C027/C023/**003C** fall
through to the pre-existing M1 handling. So the 342 keyex change cannot create the Finding-1 hazard.
`342 MAP[0x2f]=Byte(1)` (parsed from the image) → id 1, the same id the device-verified C027/C023 use.

### B.4 Semantic spot-checks (no new bug)
- Routing `gcm_params` / conn-state caves and GHASH/CTR repurposed routines carry correct arg counts
  and the corrected write site `0x23ef`; all 28 blobs decode clean (validator [2]).
- Split GCM read (`readGcmTag` 341B @0x7243, `readGcmOpen` 178B @0x2605) and the GCM write handler are
  **execution-validated against a NIST SP 800-38D / AES-GCM oracle** (decrypt+seq++ 30/30,
  tamper-reject 30/30). That is the strongest evidence in the tree and it is crypto-correct offline.
- Residuals are device-execution hypotheses the manifest already isolates: read rejoin `@0x5a53` and
  the MAC-bypass on the read path. Cannot be settled offline; see §C.

---

## C. Verification-infrastructure gaps + minimum tests for Main/device

1. **Offered-suite → keyex-id reachability oracle (covers Finding 1 & 3).** Neither validator parses
   the actual offered priority list and resolves each suite through the (TLS+SSL) maps to the SKE
   `tableswitch` / CKE `lookupswitch` arm it reaches. Add a check that (a) no offered suite lands on a
   cannibalized DH arm (0x25d0 family) and (b) no RSA-keyex suite reaches `cave_cke`. For 1098 today
   this would **fail on 003C** unless the priority excludes it.
2. **Renegotiation-aware ClientHello check (Finding 2).** `ext_bytesim` validates an initial
   ClientHello only. Add a mode asserting that on a renegotiation `field24/field25` are honored, or
   document that M1 does not support renegotiation.
3. **End-to-end record-framing oracle.** Offline sims stop at the extension block. A record/handshake
   framing oracle that builds the whole ClientHello (record len, 3-byte handshake len, body) from the
   emitted writes and checks the backpatched lengths would close the last 1098 framing assumption.
4. **maxStack/maxLocals header semantics (Finding 5).** Pin the header field for
   `getKeyExchangeAlgorithm` directly from the method table (the `0x16` value is implausibly large for
   a getter) so the `+1` bump is known-necessary rather than cargo-culted.
5. **Device-only residuals (both profiles), cannot be settled offline:** 342 read rejoin `@0x5a53` and
   read-path MAC bypass; 1098 post-flash handshake against a live ECDHE AES-128-CBC-SHA256 server;
   the trailing 680 B signature is stale after any 1098 patch → device re-sign required.

---

*No active `claude_1098/` or `claude_m2/` tool files were modified. No helper scripts were needed
beyond throwaway disassembly in the session scratchpad. No device/live actions taken.*

## MAIN UPDATE 2 — 2026-12-26T15:15Z — M2_WRITE_PATH_AUDIT accepted with corrections; task complete/STOP

- Accepted real lead: manifest patch 22 (14B @0x25f7) overwrites tail of preceding
  `getSupportedCipherSuites @0x25b8` (`0x25f7..0x25fb`) because `getSupportedCipherSuitesNoAnonymous @0x2605`
  had compact 9-byte header (`0x2600=0x46>1`). Device test next: full M2 minus patches 22/23.
- Corrected false alarms: patches 21 (`0x7235`),15 (`0x2782`),13 (`0x5122`),17 (`0x5d07`) already target
  true 14-byte headers (baseline byte `code_start-5 == 0x00`); no overrun.
- Call-path claim (`getSupportedCipherSuites` invoked during ClientHello) unconfirmed; static token scan
  finds no callers inside crypto-10. Audit task complete; stop here.
