# 342 M1 ECDHE-RSA/ECDSA AES128-CBC-SHA256 — handshake audit

Offline, read-only. No device actions, no live/web edits. Author: Claude.
Date: 2026-12-25.

Inputs audited:
- `/tmp/opencode/analysis_backup/tls342/net_rim_crypto-10_342_code.bin` (original code)
- `/tmp/opencode/analysis_backup/net_rim_crypto-10_342_data_raw.bin` (original data)
- `/tmp/opencode/patch_image.py`, `m1_assemble.py`, `validate_m1.py`, `coddis.py`
- `/tmp/opencode/web/fix_t4.html`, `fix_m1.html`, `stage_cipher_m1.js`
- Per-method disassembly dumps `dis_*.txt`; method map from `astra_out_js/tls342_layout_report.json`

Machine-readable companion: `astra_out_js/claude_m1_audit/audit_findings.json`
(and `/tmp/opencode/claude_m1_audit/audit_findings.json`).

---

## 0. TL;DR

- **The alert-`02 47` root cause is a signedness mismatch at `checkCipherSuite@0x548f`, and it is already fixed correctly in the validated pipeline** (`patch_image.py` / `stage_cipher_m1.js` / `web/fix_m1.html`), which stores the priority table at data `0x378` as **signed** ints `27c0ffff 23c0ffff 3c000000 2f000000`. `validate_m1.py` passes end to end (`VALIDATE_M1_OK stub_instructions=314 entries=17`).
- **`web/fix_t4.html` uses a different, unvalidated strategy** (unsigned `0x378` + an `i2s` bytecode cave at `0x548f`/`0x5140`). That cave is internally correct, but `fix_t1/t2/t3` are unsigned **without** the cave, so they are guaranteed to raise alert `0x47`. **Recommendation: deploy `fix_m1.html` (signed table) and retire `fix_t*`.**
- The task narrative said `checkCipherSuite` is at `0x548f` and the cave at `0x5140` — **both are correct**; the narrative's "current `0x378` is unsigned" describes the `fix_t*` branch, not the validated python pipeline (which is already signed).
- Beyond the alert, the post-ServerHello path is **structurally sound** but has **five runtime-dependent unknowns** (P1–P5 below) that need on-device instrumentation. None is a confirmed bug offline.

---

## 1. `checkCipherSuite@0x548f` verification (task item 1)

### 1a. The real call graph

`serverHello@0x323b` stores the negotiated suite into `field19` via `readShort` (sign-extends):
```
32da: 5f13      putfield field=19     ; field19 = (short)C027 = 0xFFFFC027 = -16345
...
32e8: 3f de64   aload_0; invokevirtual_short slot=25 argc=1   ; offered int[]  (getCipherSuites)
32eb: 6713      aload_0_getfield field=19                      ; selected
32ed: 07128f54  invokestatic -> 0x548f  (checkCipherSuite)
32f1: 9616      ifne -> 3308            ; true => continue
...
32ff: ...419271 sendAlert(0x47)         ; false => fatal insufficient_security
```

`checkCipherSuite@0x548f` (`SSLHandshakeUtilities.checkCipherSuite`, 0x548f–0x54be) is an **int[] exact-match**:
```
548f: enter
5490: aload_0; arraylength; istore_2          ; offered[] length
5493: iconst_0; istore_3                       ; i = 0
5495: iload_3; iload_2; if_icmpge -> 54a6      ; loop
5499: aload_0; iload_3; iaload                 ; offered[i]  (full 32-bit int)
549c: iload_1                                  ; selected (signed)
549d: if_icmpne -> 54a1
549f: iconst_1; ireturn                        ; match -> true
54a1: iinc i; goto 5495
54a6: iconst_0; ireturn                        ; no match -> false
```
`iaload` loads the full stored int; `selected` is the sign-extended `readShort`. **Therefore the offered array must contain `0xFFFFC027` (signed), not `0x0000C027`.**

### 1b. Where the offered array comes from

`slot25` → `TLSHandshakeProtocol.getCipherSuites@0x87ec` → `TLSCipherSuites.getPriority@0x741d`, which the patch replaces with a static `arrayinit int[4]` sourced from **data `0x378`**. Confirmed callers of `0x741d`: `0x87ec` (getCipherSuites, used for ClientHello) and `0x882a` (getRawCipherSuites, used for the checkCipherSuite offered list). So the single `0x378` table feeds **both** the ClientHello suite bytes and the acceptance check.

### 1c. The two fixes, and the current divergence

| Artifact | `0x378` bytes | `0x548f` cave | Result |
|---|---|---|---|
| `patch_image.py` / `stage_cipher_m1.js` / `web/fix_m1.html` | `27c0ffff 23c0ffff 3c000000 2f000000` (**signed**) | none | **Correct, validated** |
| `web/fix_t4.html` | `27c00000 23c00000 ...` (unsigned) | `0e a2 af fc`@0x548f + i2s cave@0x5140 | Correct but unvalidated |
| `web/fix_t1/t2/t3.html` | unsigned | **none** | **Always alert 0x47** |

- **Signed-table fix (A):** offered[0] = `-16345` == selected `-16345` → match → no alert. No bytecode cave. This is what `validate_m1.py` checks (`data[0x378:0x388] == struct.pack('<iiii', -16345, -16349, 0x3C, 0x2F)`), and it passes.
- **i2s-cave fix (B, fix_t4 only):** keep unsigned `0x378`, normalize the offered value:
  - `0x548f = 0e a2 af fc` → `enter; goto_w 0x5140` (operand `af fc` = `0xfcaf`, `0x5490+1+(-849)=0x5140` ✓)
  - cave `0x5140 = 3f a7 4f 23 50 3a 39 99 0f 3f 3a af 72 38 94 03 2c 18 78 03 01 a1 ef 23 18`, i.e. the same scan loop with **`i2s` (0x72) inserted after `iaload`** so `0x0000C027 → 0xFFFFC027` before the compare. Branch math verified: loop head `0x5145`, match→`ireturn@0x5151`, CONT `iinc@0x5152`, END `iconst_0/ireturn@0x5157`; stack depth 2, within the `enter@0x548f` frame.

Both are valid and even compose harmlessly (`i2s` of an already-signed value is idempotent). **Recommend A (validated, caveless).**

### 1d. Cave safety and `verifyCertificateCapabilities`

`0x5130 = SSLHandshakeUtilities.verifyCertificateCapabilities` (0x5130–0x5302). Its body begins with an **18-case `tableswitch@0x513b`**, whose operand/offset table spans `0x513c–0x5166`. The patch stubs the method to `0e 1f` (`enter; return`), so the tableswitch never runs and its operand bytes are **dead** — the `0x5140–0x5158` cave lives entirely inside that dead table, and nothing else branches into it. **Safe cave, confirmed.** (`checkCipherSuites@0x4a77` is a *different*, byte-oriented method — see §2 — and is not involved in the alert.)

---

## 2. Signed/unsigned suite-ID uses after ClientHello (task item 2)

| Site | Role | Sign-sensitive? | Notes |
|---|---|---|---|
| data `0x378` int[4] | offered-suites store | **yes** | must be signed (or normalized) |
| `getPriority@0x741d` | returns int[4] from `0x378` | inherits `0x378` | feeds ClientHello + checkCipherSuite |
| `serverHello field19@0x32da` | selected suite | **yes** | `readShort` sign-extends |
| `checkCipherSuite@0x548f` | int[] exact-match | **yes** | the alert-0x47 site |
| `checkCipherSuites@0x4a77` | byte[] 2-byte match | **no** | per-byte `i2b` both sides; inherently safe; **not** the alert site |
| `getKeyExchangeAlgorithm@0x70d5` | suite→kex; remaps C027/C023/003C→0x2f | n/a | its `iipush` literals are already signed (`-16345,-16349,0x3C`) to match `readShort` |
| `getConnectionState@0x6db9` switches | suite→cipher/mac | handled by default-redirect | C027 falls through to AES128-CBC-SHA256 default |

**No remaining unmitigated signed/unsigned mismatch found on the TLS path** once `0x378` is signed (fix A) or the `i2s` cave is present (fix B). The only byte-match path (`checkCipherSuites@0x4a77`) is sign-safe by construction.

---

## 3. Post-ServerHello M1 path (task item 3)

### 3a. ServerKeyExchange `0x3621` / EC handler `0x3657`

`serverKeyExchange` reads the SKE into a buffer, then dispatches on the kex ordinal:
```
362e: aload_0_getfield field20(TLSRecordProtocol); invokevirtual slot34  ; getKeyExchangeAlgorithm()
3634: invokevirtual slot11 -> istore_3                                   ; ordinal (Byte value)
3637: iload_3; tableswitch(12)
      idx0->3a55  idx1->3657  idx2->3663  idx3->3657  idx4->3657
      idx5..9,11->3791  idx10->3a55
```
The EC handler (`ske_ec_handler`, 64 B) is placed at **`0x3657`**, overwriting the original "unexpected-SKE → `sendAlert(0x0a)`; `goto_w 0x3a5e`" case. It reads `curve_type(1)+named_curve(2)` as unsigned bytes, `point_len(1)`, `readFully(point)`, builds `ECPublicKey(new ECCryptoSystem("EC256R1"), point)`, `putfield 7`, then `goto_w 0x3a5e` (method tail).

**Design trick (verified):** `getKeyExchangeAlgorithm@0x70d5` remaps C027/C023/003C to suite `0x2f` and returns `KEY_EXCHANGE_MAP_TLS.get(0x2f)` (the RSA kex `Byte`). The intent is that RSA's kex ordinal indexes a dispatch slot (1/3/4) that routes to `0x3657` — now the EC handler. **This is the top on-device risk (P1): it only works if `KEY_EXCHANGE_MAP_TLS[0x2f]` ∈ {1,3,4}.** I could not read the live `IntHashtable` offline.

Leaving the trailing sigalg+signature unread (P4) is **likely safe**: the transcript hash is almost certainly updated from the raw handshake message in `read@0x4afe`/`updateHash@0x4ac4` before dispatch, and the SKE is read into a bounded buffer first, so framing for ServerHelloDone is not desynced. Confirm both on device.

### 3b. ClientKeyExchange `0x816c` (TLS)

Replaced body (`cke_ec_rsa_handler`, 176 B incl. pad; header maxStack `0x816b=0x03`). Branches on `field7 instanceof ECPublicKey`:
- **EC:** `curve=ECCryptoSystem("EC256R1")`; `kp=ECKeyPair(curve)`; `shared=ECDHKeyAgreement.generateSharedSecret(kp.getECPrivateKey(), (ECPublicKey)field7, false)`; `field10=shared`; `point=kp.getECPublicKey().getPublicKeyData(false)`; write **1-byte** length + 65-byte uncompressed point.
- **RSA:** `body=generatePremasterSecret()`; write **2-byte** length + body.

Stack/control verified by `validate_m1.py` (max 3). This is a correct TLS1.2 ECDHE ClientKeyExchange. **Verify on device** that the module-04 class/routine ordinals for `ECCryptoSystem/ECKeyPair/ECPublicKey/ECDHKeyAgreement` and the `generateSharedSecret(...,boolean)` signature match the 342 crypto-10 module actually loaded (cross-check the 1098↔342 ordinal deltas in `AGENT_SYNC.md`).

### 3c. generateMasterSecret / PRF (P2)

`TLSHandshakeProtocol.generateMasterSecret@0x8768` concatenates client+server randoms and runs a TLS1.2 **SHA-256** PRF (`new classidx30`, `ldc "SHA256"`) keyed by the premaster `aload_1` → 48-byte master. For ECDHE the premaster must be the **raw ECDH shared secret** (P-256 X, 32 B) with **no `0x0303` prefix** (that prefix is RSA-PMS-only). The CKE handler stores the raw `generateSharedSecret()` output in `field10`. **Verify on device** that the caller passes `field10` (not a legacy 48-B `0303`-prefixed RSA PMS) into `generateMasterSecret` for the EC case.

### 3d. getConnectionState / cipher for C027 (P3)

`TLSCipherSuiteFactory.getConnectionState@0x6db9` is patched at `0x6e74` (`3c 00 da 00`), `0x6e94` (default redirect `bc 00`), `0x702f` (`3c 00 2a 00`), `0x704f` (default redirect `0c 00`), and `0x705b` (SHA-256 MAC branch `41 24 20 de 59 41 28 bc 15 de 55 41 1b`). **Mechanism for C027:** C027 is not an explicit case, so it falls through the **redirected default** to the AES128-CBC + HMAC-SHA256 state; the explicit `0x3C` pairs cover the RSA variant of the same cipher/MAC. **Verify on device** the resulting state has MAC length 32 (SHA-256), 16-B AES key, explicit 16-B IV, and that read/write states and encrypted-Finished framing match.

### 3e. Certificate handling

`verifyCertificateCapabilities@0x5130` and `verifyServerCertificate@0x4db5` are both stubbed `0e 1f`, so neither ECDSA nor RSA server certs are rejected before SKE. Consistent with the stated research goal.

---

## 4. getKeyExchangeAlgorithm overwrite hazard (task item 4)

`TLSCipherSuites.getKeyExchangeAlgorithm@0x70d5` body is **50 bytes (`0x70d5–0x7107`)** and overruns into `TLSCipherSuites.getSupportedCipherSuites@0x70ec` (0x70ec–0x7139), clobbering its ~9-byte header (`0x70e3–0x70eb`) and first ~27 body bytes.

**Is it called?** No direct `invokestatic` caller of `getSupportedCipherSuites@0x70ec`, `getSupportedCipherSuitesNoAnonymous@0x7139`, or `prioritize@0x7353` exists anywhere in the `net_rim_crypto-10` module. The ClientHello suites come from `getPriority@0x741d` (static arrayinit), not from `getSupportedCipherSuites`. **So the overwrite is currently benign within this module** (matches the "tests work without that method" observation).

**SSL/TLS duality resolved:** `getKeyExchangeAlgorithm@0x70d5` is confirmed live on the TLS path — callers `0x6dc3` (`TLSCipherSuiteFactory.getConnectionState`) and `0x8c44` (`TLSRecordProtocol.getKeyExchangeAlgorithm`) both do `invokestatic 07 1b d5 70` → `0x70d5`. The SSL duplicates (`SSLCipherSuites.getKeyExchangeAlgorithm@0x25a1`, reached via `SSLRecordProtocol@0x611b` / `SSLCipherSuiteFactory@0x20db` using `07 0d a1 25`) are **not** used by TLS1.2 (TLS uses the `TLS*` classes). The two hierarchies even use different KEY_EXCHANGE statics (`0x701b` TLS vs `0x330d` SSL). **No unpatched getKeyExchangeAlgorithm remains on the TLS path.**

### Recommended safe relocation (exact bytes)

Replace the body at `0x70d5` with a 4-byte trampoline and move the body to a cave, leaving `getSupportedCipherSuites` intact:

- `0x70d5`: `dd a2 <lo> <hi>` = `enter_narrow; goto_w CAVE`. `enter_narrow` establishes the frame; the cave body does not re-enter and ends with `areturn`. Keep header `0x70d4 = 0x17` (maxStack 3).
- Cave body (49 B, the current body minus its leading `0xdd`):
  ```
  6d 1b 70 00 37 72 26 27 c0 ff ff 94 05 24 2f a1
  1d 37 72 26 23 c0 ff ff 94 05 24 2f a1 10 37 72
  26 3c 00 00 00 94 05 24 2f a1 03 37 72 01 0c 00
  02 c2 01 0a 1b
  ```
- Suggested cave location: `verifyCertificateCapabilities` dead region at/after `0x5160` (method runs to `0x5302`). `goto_w` operand from `0x70d6` = `target − 0x70d7`; for `0x5160` that is `−0x1f77` (fits signed 16-bit). **Ensure the chosen cave does not overlap the `0x5140–0x5158` `i2s` cave if fix_t4's approach is in play.**

Low urgency (no live caller), but cheap and removes a latent hazard.

---

## 5. Prioritized next-blocker list

1. **P1 — SKE dispatch ordinal (F4).** Confirm `KEY_EXCHANGE_MAP_TLS[0x2f]` byte value ∈ {1,3,4} so C027 reaches the EC handler at `0x3657`. Instrument `iload_3` at `0x3637` on device. *Highest likelihood of being the next failure.*
2. **P2 — master-secret input (F9).** Confirm the raw 32-B ECDH secret (`field10`) — not a `0x0303`-prefixed 48-B RSA PMS — is fed to `generateMasterSecret`.
3. **P3 — ConnectionState for C027 (F10).** Confirm default-redirect yields AES128-CBC + HMAC-SHA256 (MAC 32 B, IV 16 B) and encrypted Finished framing.
4. **P4 — transcript hash (F8).** Confirm the full raw SKE (incl. signature) is hashed before the EC handler drops it, and no record desync.
5. **P5 — getSupportedCipherSuites overwrite (F6).** Apply the §4 cave relocation. Benign today; do it to be safe.

## 6. Recommendations

- **Deploy the validated signed-`0x378` pipeline** (`web/fix_m1.html`, or regenerate from `stage_cipher_m1.js` via `patch_image.py`). **Retire `fix_t1..fix_t4`** to remove the unsigned/cave divergence.
- If the `i2s` cave (fix_t4) is kept instead, also flip its `0x378` to signed (harmless) and keep the verified cave.
- Apply the §4 cave relocation for `getKeyExchangeAlgorithm`.
- Before assuming completion past ServerHello, instrument P1–P5 on the next device run.

No live changes were made. All extraction and validation were offline and read-only.
