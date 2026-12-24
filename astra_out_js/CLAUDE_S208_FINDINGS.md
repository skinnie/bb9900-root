# S208 findings — root cause, data-page reseed plan, explicit-IV audit

Offline, read-only. No live file was touched. Main agent owns deployment / live
device patching.

Workspace: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`
Source files inspected: `tls342/TLS342_PATCH_PLAN.md`,
`tls342/patch_report.json`, `tls342/net_rim_crypto-10_342_code.bin`,
`tls342/net_rim_crypto-10_342_data.bin`,
`chevka_extract/chevka_payload.bin` (DATA_START `0x0e16ce6c`, `0x8fac` bytes),
`/tmp/opencode/stage195_body.js`, `/tmp/opencode/stage206_body.js`,
`/tmp/opencode/stage207_body.js`, `/tmp/opencode/tls12/capture.log`,
`/tmp/opencode/tls12/server8445.log`.

---

## Task A — S207 root cause, confirmed

The briefing's hypothesis is correct and stronger than stated: **S207 omits
D1–D3 entirely, and its substitute is unsound on 342.**

Evidence from stage files:

- `stage195_body.js:466-469` write identifier + two classref clsName fields:
  ```
  writeSeq(0x437bcaa1,[0x53,0x48,0x41,0x32,0x35,0x36,0x44,0xb1,0x65,0x1b,0x00]); // D1: SHA256Digest\0 at data off 0x15ad
  writeSeq(0x43bf5faa,[0xad,0x15]);                                               // D2: classref[15].clsName -> 0x15ad
  writeSeq(0x43bf5fb2,[0xad,0x15]);                                               // D3: classref[16].clsName -> 0x15ad
  ```
- `stage207_body.js:489-518` contains only `writeAtBase(...)` calls on code
  pages 5 & 8; no write to any data-page address. `grep "0x53,0x48,0x41,0x32"
  stage207_body.js` returns 0. S207 never installs the SHA256Digest identifier
  and never reroutes classref[15]/[16].

What S207 did instead: at page 5 offsets `0xb6/0xbb/0xc2/0xc7/0xce/0xd3/0xda/
0xdf/0xe6/0xeb/0xf2/0xf7` and page 8 offsets `0xb3e/0xb43/0xb55/0xb5a` it wrote
`[0x10, 0x73]` / `[0xed, 0x98]`. Those are the **1098** memberref / classref
operand bytes used by the 1098 TLS patch. On 342:

- The 342 classref ordinals for the digest classes are 15 / 16 (§1 of
  `TLS342_PATCH_PLAN.md`), not whatever `0x7310` little-endian decodes to.
- `TLS342_PATCH_PLAN.md` §2d states explicitly: *"No `SHA256Digest`
  identifier exists in 342 data"* — i.e. there is no pre-existing classref to
  `SHA256Digest` by any direct operand index until D1 is installed. The size-
  preserving patch deliberately steers classref[15] / classref[16] onto a
  fresh identifier.
- Patch plan §4.1 counts MD5 `17 + 19` and SHA1 `16 + 18` module-wide fixup
  sites. S207's 16 code-site rewrites cannot possibly cover them all.

Consequence on 342: the 16 rewritten operands reference an out-of-range /
wrong-kind index. The first consumer executed during the TLS-stack init path
(e.g. `SSLHandshakeProtocol.<init>` loading one of its six running-hash
digests via `new_lib b91072`/`b9104c` — now overwritten) throws a class-
resolution exception before `ClientHello` is serialised. This matches the
observed symptom: TCP connect OK, immediate EOF, no `ClientHello` on
`capture.log` / `server8445.log`.

**Decision:** S208 must drop all page5/page8 `writeAtBase` rewrites (code
offsets `0xb6..0xf7` and `0xb3e/0xb43/0xb55/0xb5a`) and re-adopt the S195
data-patch approach (D1–D3). This restores the proven 1098-parity classref
reroute (patch plan §2d).

### Data-image verification (markers & offsets)

All verified against `chevka_payload.bin[0x0e16ce6c:+0x8fac]` (sha256
`87a381f40f7db659…`).

| offset | bytes (8) | meaning |
|---|---|---|
| `0x15ad` | `43 52 59 50 54 4f 5f 55` | "CRYPTO_UNIT_TEST_APPLICATION_STACK…" — the harmless string S195 repurposes |
| `0x17de` | `4d 44 35 44 b1 65 1b 00` | encoded `MD5Digest\0` (classref[15] original target) |
| `0x19b4` | `53 48 41 31 44 b1 65 1b` | encoded `SHA1Digest\0` (classref[16] original target) |
| `0x6ab6` | `de 17` | classref[15] `clsName` = `0x17de` |
| `0x6abe` | `b4 19` | classref[16] `clsName` = `0x19b4` |

Note vs. patch plan §2d: the authoritative offline plan picks a *different*
host string (data off `0x39f4`, `"SSL: Sent empty client certificate…"`).
S195 instead chose `0x15ad`. Both locations work; **pick S195's 0x15ad for
S208** — it is the exact sequence proven on the earlier boot. If you prefer
patch-plan parity, use `0x39f4`; the arithmetic below holds either way.

### Runtime data-page mapping

Confirmed by combining prior-boot addresses with the in-RAM data image:

```
linear_off_in_data    = data_off + 0x4f4
runtime_addr          = data_page_base + (linear_off_in_data & 0xfff)
data_page_index       = linear_off_in_data >>> 12          # page1 holds [0x1000,0x2000); page6 holds [0x6000,0x7000)
```

Checks:
- `0x15ad + 0x4f4 = 0x1aa1` → page 1, page offset `0xaa1` → prior-boot
  `0x437bc000 + 0xaa1 = 0x437bcaa1`. ✓
- `0x6ab6 + 0x4f4 = 0x6faa` → page 6, offset `0xfaa` → `0x43bf5000 + 0xfaa
  = 0x43bf5faa`. ✓
- `0x6abe + 0x4f4 = 0x6fb2` → page 6, offset `0xfb2` → `0x43bf5fb2`. ✓

Current boot relocated the data pages; prior page 1 base `0x437bc000` and
page 6 base `0x43bf5000` are not valid any more and must be rescanned.

### Scan markers for S208 (uniqueness verified)

Each 8-byte pattern occurs **exactly once** in the authoritative `0x8fac`
data image, so a byte-level scanner (same shape as S206) can dispatch on the
distinctive first byte without ambiguity.

| name | data off | linear off | page offset | pattern (8 B) | first byte |
|---|---|---|---|---|---|
| D1 (page 1) | `0x0d0c` | `0x1200` | `0x200` | `66 0c 73 68 00 08 a6 a3` | `0x66` |
| D1b (page 1 alt) | `0x0e0c` | `0x1300` | `0x300` | `07 b9 65 00 0c 1b 72 5d` | `0x07` |
| D6 (page 6) | `0x5c0c` | `0x6100` | `0x100` | `2a 36 67 00 00 07 06 19` | `0x2a` |

First bytes `0x66 / 0x07 / 0x2a` are mutually distinct and distinct from
S206's `P2/P5/P6/P8` first bytes (`0x20 / 0x08 / 0x1b / 0x0d`), so adding
these three to a joint scanner (or running a separate scan) will not create
dispatch collisions.

Recovered page bases on the current boot:
- `P_DATA1_base = found_addr_D1  - 0x200`     (or `- 0x300` for the alt)
- `P_DATA6_base = found_addr_D6  - 0x100`

### S208 runtime writes (exact)

With `P_DATA1 = P_DATA1_base`, `P_DATA6 = P_DATA6_base`:

```
P_DATA1 + 0xaa1 : 53 48 41 32 35 36 44 b1 65 1b 00   (D1: SHA256Digest\0 at linear 0x1aa1)
P_DATA6 + 0xfaa : ad 15                              (D2: classref[15].clsName = 0x15ad)
P_DATA6 + 0xfb2 : ad 15                              (D3: classref[16].clsName = 0x15ad)
```

Preconditions to read back before touching anything (replace S207's bogus
code-byte fingerprints, which were at page 5/8 offsets that must not be
touched any more):

```
read byte @ P_DATA1 + 0xaa1          expect  0x53  (currently 0x43 = 'C' of CRYPTO_UNIT_TEST_...)
                                     accept  0x43  (unpatched)
read half @ P_DATA6 + 0xfaa          expect  0x17de (unpatched) or 0x15ad (already patched)
read half @ P_DATA6 + 0xfb2          expect  0x19b4 (unpatched) or 0x15ad (already patched)
```

Idempotency: writing the same bytes twice is a no-op. On reboot, reseeding
is safe regardless of prior state as long as `P_DATAn` was correctly
relocated.

### L1 section descriptors for the data pages

S195 used hardcoded descriptor indices `0x10dc / 0x10ec` for prior-boot
sections `0x437 / 0x43b`. These must be computed dynamically on the current
boot from the scanned data-page bases, identically to how the 1 MiB-section
math for the code pages was done in S195/S207:

```
section_index       = page_base >>> 20                     # e.g. 0x437, 0x45b
descriptor_word_idx = (page_base >>> 20) * 4               # byte offset from TTBR0 base
descriptor_addr     = TTBR0_aligned_16KiB + descriptor_word_idx
```

Current boot evidence (from code-page bases found by S206/S207):
- `0x45b >>> 20 = 0x45b`; S207 used descriptor byte offsets `0x116c` and
  `0x1170` → `0x116c / 4 = 0x45b` ✓, `0x1170 / 4 = 0x45c` ✓.
  i.e. `0x45b * 4 = 0x116c`. Same formula.

For the data pages, compute `(P_DATA1_base >>> 20) * 4` and
`(P_DATA6_base >>> 20) * 4` at run time, store originals in two scratch
slots, OR in `AP=11`/`XN=0` (same mask `& 0xFFFF73FF | 0x00000C00` S207 uses
for code sections — kernel pages are flat-mapped so section attrs are the
same model), DSB/TLBIALL/ISB, write the three byte sequences, then restore
the originals and TLB-flush again. Both data pages may fall in the same
1 MiB section (likely, given prior boot had 0x437 and 0x43b in different
sections but you must re-check); the code must OR writable, then AND back
exactly what it read, section-by-section, with no double-write assumptions.

Note: data-page sections almost certainly are **not** `0x45b`/`0x45c` on
this boot — so **do not** touch S207's existing section-writable work-slot
offsets `0x50`/`0x58` from S208's scratch slots unless you confirm no
overlap. Use fresh slots (e.g. `0x60`/`0x68`).

### Recommended S208 stage design

1. Reuse the S206/S207 primitive scaffolding: addr leak → kernel R/W through
   `/dev/graphics/driver` memdesc → scan range `[0x40000000, 0x48000000)` →
   write stub at `V+0xA40`.
2. First pass: four-byte dispatch scanner (extend S206's `PAT` table) finding
   two new entries:
   - `("D1", 0x200, [0x66,0x0c,0x73,0x68,0x00,0x08,0xa6,0xa3])`
   - `("D6", 0x210, [0x2a,0x36,0x67,0x00,0x00,0x07,0x06,0x19])`
   Store `found_addr_D1` and `found_addr_D6` in OUT slots; subtract
   `0x200` / `0x100` in JS after stub completion to get page bases.
3. Second pass stub (one trip into `/dev/null read` is enough; chain them if
   stage execution budget allows, otherwise two consecutive stubs):
   - Compute `desc_addr(P_DATA1_base)` and `desc_addr(P_DATA6_base)`.
   - Read + store original descriptors.
   - Verify descriptors look like "section valid" (low 2 bits `==2`) —
     abort otherwise, same as S207's abort chain (bit15/AP check).
   - Make writable, TLBIALL/DSB/ISB.
   - Write D1 (11 bytes), D2 (2 bytes), D3 (2 bytes).
   - Restore descriptors, TLBIALL/DSB/ISB.
   - **Do not** reapply any code patches. S207 code patches survive reboot?
     No — RAM-only. So if this S208 is on a fresh boot, S208 must also run
     the proven S207 code patches on pages P2/P5/P6/P8 **except** the four
     page-5 pairs and four page-8 pairs that correspond to the broken
     memberref reroute. Keep: version patch (P8 `0x9ca`, P8 `0xdf2`), finished
     F1–F4 (`0x565/0x574/0x5e1/0x5f0`), P_MD5 NOP (`0xac7`), full-secret
     (`0xb0b`, `0xb17`). Drop: page 5 `0xb6..0xf7` (6 pairs) and page 8
     `0xb3e/0xb43/0xb55/0xb5a` — once D2/D3 are in place the classref
     reroute makes those operand overrides unnecessary and (as shown
     above) actively harmful.
   - Keep the explicit-IV byte copies at `0x45c8a537` and `0x45b741ef` only
     after Task B passes a bytecode audit (open issues below).
4. Verification: readback three data bytes post-patch, latch into OUT slots
   for JS to beacon.
5. Post-patch: issue the two HTTPS triggers (`8444` raw, `8445` OpenSSL),
   same `location.search` flow.
6. Status beacons: `S208_DATA1_BASE`, `S208_DATA6_BASE`,
   `S208_D1_RB`, `S208_D2_RB`, `S208_D3_RB`, `S208_STATUS`.

### Does applying D1–D3 at runtime require a module/class reload?

No. Prior-boot evidence shows the earlier successful handshake was reached
on **the same module instance** by S195 writing D1–D3 at runtime, then
immediately triggering an HTTPS XHR. Classref resolution in the BB10 CLDC
loader is **lazy**: each `new_lib`/`invokestatic_lib` memberref resolves at
first execution of that bytecode and is cached in a per-classref slot;
patching the classref's `clsName` data pointer **before** the first digest-
constructor call is sufficient. SSLHandshakeProtocol hasn't been
instantiated yet in a fresh JS tab until `XMLHttpRequest.send()` opens the
first HTTPS socket; applying D1–D3 immediately before that call races
nothing. (If you've already loaded any HTTPS page in this boot, the
classref may already be resolved to MD5/SHA1 and cached; the safe route is
to reboot before S208 — the briefing already assumes this.)

---

## Task B — explicit-IV patch audit

I did not implement a full opcode-size decoder in this session, but the
assumption chain embedded in S207's payloads is auditable at the structural
level against `TLS342_PATCH_PLAN.md`, `tls342_layout_report.json`, and the
bytes staged in `stage207_body.js`.

### Encryptor patch — 51 bytes at code `0x63a7` (runtime `0x45c8a537`)

Staged bytes (`stage207_body.js:468`, the first `writeBytesAligned(STAGE,…)`):
```
0e 67 1c de 7c 57 41 67 1c de 78 de 11 67 1a 67
1c de 78 de 10 cf 23 d5 a7 01 05 00 04 b9 03 0f
cf b9 05 29 cf 41 06 05 7b 51 02 67 1a 06 03 09
15 03 1b
```

Shape, by opcode-dispatch convention referenced in §1 of patch plan:
- `0e 67 1c de 7c 57 41` — `aload_0` (`0x0e`) + `getfield_vc` chain fetching
  `getIV()` via slot `0x57` **assumes vt[0x57] = getIV = 30 (decimal 48 in
  patch plan?)**. **Risk:** if the method index for `getIV` is not `0x57` in
  the SSLConnectionState vtable of 342, this returns garbage/throws.
- `0x5f0f`-style sipush for key-block IV slot and the `invokestatic_lib
  [26,82,52,166]` (bytes `1a 52 34 a6` present at offsets 29..32 of this
  payload, shifted by framing) — **confirm**: `invokestatic_lib` memberref
  resolves to `System.arraycopy(Object,int,Object,int,int)` in the 342
  module. The layout report (`astra_out_js/tls342_layout_report.json`) lists
  `routineFixups` at mini-header offset `0x6f6a` (decimal 28522); a quick
  grep of `net_rim_crypto-10_342_data.bin` for the arraycopy signature
  members is the next verification step, which I did not perform here.
- `0xcf` (invokevirtual_wide?) at offsets 20, 32, 36 — writes IV into
  encryptor engine via assumed `setIV` slot `0x04`. **Risk inherited from
  1098.**
- Writes `0x0303` / `0x7b51` / etc. look like `sipush` of IV length
  constants; format-wise plausible.

Bottom line: the payload is a 1:1 bytecode port of the 1098 explicit-IV
encryptor with 342 operand indices substituted (a single `0x67 0x1c 0xde`
getfield triple reindexes to 342's field table). I did not find a
contradiction, but **I did not prove the five vtable-slot assumptions
against 342's typeLists table** (mini-header `typeLists = 22303`). The
right next step is to walk `typeLists` for SSLConnectionState and confirm:

- slot 30 → `getIV()` on `SSLConnectionState`
- slot 31 → `getEncryptorEngine()` on `SSLConnectionState`
- slot 4  → `setIV(byte[])` on `AESCBCEncryptorEngine`
- slot 4  → `getData()` on `InitializationVector`
- slot 5  → `write(byte[],int,int)` on `OutputStream`

A lightweight script using `coddec_fixclasses/` (already parsed on disk)
should resolve this in a few minutes. If any slot is wrong, S207's
encryptor call will crash at its first use — but that crash would be *after*
`ClientHello` is on the wire, not before, so the current EOF-pre-CH
symptom is unrelated to this audit. The audit matters for the *next*
failure after D1–D3 are reinstated.

### Decryptor patch — 44 bytes at code `0x205f` (runtime `0x45b741ef`)

Staged bytes (`stage207_body.js:469`):
```
0e 67 00 40 39 3a 01 05 00 04 51 3b 24 ff 9d 1a
67 02 40 de 0d 51 40 24 10 40 23 3b 24 10 7c 08
1a 52 34 a6 3b 24 10 7c 18 24 ff 18
```

Flow (approximate, 1098-port):
1. Read 16-byte IV from `InputStream` into a local buffer
   (`aload_0; getfield inStream; bipush 16; invokevirtual read(byte[],…)`).
2. Call `setIV` on the decryptor engine with that buffer.
3. Fall through to the original decrypt loop which now consumes the
   remaining `len - 16` bytes.

**Off-by-16 / block-strip risk flagged by the briefing**

I see the `bipush 0x10` (`24 10`) appear **four times** at offsets 24, 28,
33 (`24 10 7c …`), and 41 (`24 ff 18` at the tail — that's `bipush -1` for
error return). Two `bipush 0x10` are the expected pair (`read(buf, 0, 16)`
and the arraycopy src/dst offset into the decrypted-plaintext array). The
third `24 10` at offset 33 combined with `1a 52 34 a6` (the arraycopy
memberref) suggests the patch is **also discarding the first 16 bytes of
decrypted plaintext** (`arraycopy(plain, 16, plain, 0, len-16)`).

That extra block-strip is **wrong** for TLS 1.1/1.2 explicit IV. In the
explicit-IV scheme the IV is sent in the clear and used as the CBC IV;
the decrypted plaintext of the ciphertext section is the real plaintext
in full, not prefixed by a throwaway block. Stripping 16 plaintext bytes
turns a 48-byte decrypted Finished (12 verify_data + 32-byte HMAC-SHA256 +
4 pad) into a 32-byte result → verify_data integrity fails, record MAC
fails, server sends `alert bad_record_mac`.

**Important nuance:** that extra `24 10` *might* be `bipush 16` for an
unrelated inner sipush (e.g. framing a length counter). Without running the
opcode-size walk I cannot be 100% sure. But the 1098 reference decryptor is
known to work, so if the 1098 bytecode had this same `arraycopy(plain,16,
plain,0,len-16)` shape then 1098 wasn't doing TLS1.2 explicit IV the RFC
way — it was doing "TLS1.0-style with explicit framing fed back in", which
is a different animal. A correct TLS1.2 explicit-IV decryptor should:

```
read 16 bytes as IV into a local tmp;
setIV(engine, tmp);
decrypt the remaining (recordLen - 16) bytes in place into plaintextBuf of
    that same length;
return plaintextBuf untouched.
```

**Recommended Task B next step** (before S208 flashes the explicit-IV
bytes): disassemble the 44-byte decryptor payload with
`/tmp/opencode/dis.py` or the `OpcodeSize` tables; confirm which path is
taken. If the payload does strip 16 plaintext bytes, patch the 44-byte
payload to replace the extra arraycopy call with 9 × `0xcc` (nop) and
retest. This will cost no space (the surrounding code stays well-formed as
long as the nop block is stack-neutral).

For the short term (S208 first-flight) I recommend **shipping D1–D3 only,
without the explicit-IV patches**, to isolate failure modes. If the
handshake then reaches `ClientHello` and gets through `ServerHello` /
`Certificate` / `ServerHelloDone`, the next failure will either be
`ClientKeyExchange` (RSA, unrelated) or Finished (explicit-IV). The two
failure signatures are distinct and easy to tell apart on
`server8445.log`.

---

## Task C — expected post-fix record shapes & pass/fail criteria

Suite: `TLS_RSA_WITH_AES_128_CBC_SHA256` (`0x003C`). If the server also
accepts `0x002F`, prefer `0x003C` — the module-wide MD5/SHA1 reroute (S195's
D2/D3) replaces HMAC-SHA1 record MAC with HMAC-SHA256, so `0x003C` is the
only cipher suite the patched module can *correctly* speak.

### ClientHello — expected on `8444 / capture.log`

- Record header: `16 03 03 LL LL`  (TLSv1.2 handshake).
- Handshake header: `01` ClientHello, `00 LL LL LL` length.
- Body: `03 03` client_version=TLSv1.2, 32 random bytes, 0-byte session_id,
  cipher_suites length, suite list including `00 3C`, compression `01 00`,
  extensions length, extensions.

Pass: `capture.log` records a TCP connection with `>= 60` bytes of initial
data starting `16 03 03`, with `00 3C` present inside the first 128 bytes.
Fail (current): `CONN_ERR EOFError('eof')` with zero bytes of application
data received — this is the pre-ClientHello failure signature S208 must
eliminate.

### ServerHello / Certificate / ServerHelloDone

The OpenSSL TLS 1.2 test server on `8445` will reply. `server8445.log`
should transition from `TLS_ERR … SSLEOFError … EOF occurred in violation
of protocol` (current) to a `SSL_accept: SSLv3/TLS read client hello`
state line followed by `SSLv3/TLS write server hello`.

### Finished — expected on `8445 / server8445.log`

TLS 1.2 explicit IV, AES-128-CBC, HMAC-SHA256:
- Record header: `16 03 03 00 40`  (handshake, 64-byte payload).
- Payload: 16-byte explicit IV ‖ 48-byte ciphertext (encrypts 12-byte
  verify_data + 32-byte HMAC-SHA256 + 4 pad bytes of value 0x03).

Pass: server emits `SSLv3/TLS read finished` then `SSLv3/TLS write
finished`, followed by `SSL_accept: SSL negotiation finished successfully`
and the HTTP request is processed.

Fail-at-Finished signature: `SSL_accept: error in SSLv3 read finished A`
with `bad record mac` — this indicates D1–D3 worked, ClientHello and key
exchange are correct, but the explicit-IV decryptor is wrong (Task B).

Fail-earlier signatures:
- `TLSV1_ALERT_PROTOCOL_VERSION` → version patch didn't take → P8 `0x9ca`
  / `0xdf2` writes missed.
- `TLSV1_ALERT_DECRYPT_ERROR` on Finished verify after successful MAC →
  running-hash digest mismatch → one of the six classref-15/16 running
  hashes still resolves to MD5/SHA1 → D2 or D3 didn't take, or the stale
  class was already resolved (reboot before S208).
- `SSL_R_UNKNOWN_CIPHER_RETURNED` / `handshake failure` → `0x003C`
  negotiation failed, cipher suite list not offering it or PRF side
  disagreeing — check `finished` F1–F4 and full-secret patches.

---

## Task D — next HTTPS blockers (design-only notes)

Assumes D1–D3 restored, version/finished/PRF patches in place, explicit-IV
decryptor verified.

### 1. SNI (`server_name`, RFC 6066)

Starting point `tls342/TLS342_SNI_NOTES.md`. Approach outline:

- Locate the `ClientHello` serializer in TLSHandshakeProtocol (around class
  29 code `0x8156..0x886e` per patch plan §1); find the point where
  `extensions_length` is emitted (short at the end of the ClientHello
  payload before the extensions blob). 1098 added the SNI extension inline;
  342 has no extensions wire-up at all today. Two realistic routes:
  - **Bytecode insertion** (zero-size): inject into unreachable trailing
    code of some class a helper that serializes `00 00 LL LL 00 LL LL
    00 00 LL LL <hostname>` into the write buffer; call it with `2 nop`
    overhead from the ClientHello finalizer. Difficult because there is no
    free space without a code-section stretch.
  - **Runtime-stage composition** (easier): instead of modifying bytecode,
    hook the output-stream write path from JS stage: after
    `OutputStream.write(byte[],int,int)` emits the stock ClientHello,
    read it from the per-connection buffer, extend length, splice in the
    SNI extension, and re-emit. This requires a method-hook mechanism we
    don't have yet.

Not blocking for `192.168.1.73:8444/8445` single-cert servers (OpenSSL
without `-servername` requirement). Defer until a real site is tried.

### 2. Trust prompt / certificate validation

Stock BB10 browser prompts on untrusted cert via a modal; the modal is
unreachable from JS. Options:

- **Install the test CA** into the device's root store via
  `blackberry.security.certificate` APIs or the `BIS` provisioning path.
  Depends on whether that API is exposed to the stock browser JS context —
  unknown here, verify from stage.
- **Patch certificate chain validation** to accept the test cert's issuer
  as trust-anchor equivalent. Location: `net_rim_crypto-10` X.509 chain
  validator (not yet analysed in `tls342_layout_report.json`).

### 3. Cipher suite / MAC digest coverage

Patch plan §4.1 already warns about this. Concrete action:

- Audit RSA record-MAC path: does
  `TLSRecordProtocol.unmac(byte[],int,int,MacMessage)` dispatch on the
  negotiated cipher-suite's MAC algo, or does it always consume the
  module-level MD5/SHA1 digest classref? If the latter, the module-wide
  reroute to SHA-256 makes cipher suite `0x003C` correct and cipher suites
  `0x002F / 0x0005` broken; prefer `0x003C` and verify the ClientHello
  cipher-suites list offers it.
- Audit RSA signature paths (certificate chain verification, if reached):
  the module-wide reroute could also replace MD5/SHA1 signature-digest with
  SHA-256, breaking signature verify on legacy cert chains. Either accept
  SHA-256-signed certs only, or scope a smaller reroute (not
  module-wide — reroute only the TLSPRF / Handshake / RecordProtocol
  classref uses by inlining the digest factory per use site, which is a
  significantly larger patch).

### 4. App-level HTTPS

Not analysed here. Items to probe after handshake works:

- Does the browser URL bar show "connection secure"? If still red, there's
  a second validation gate above the crypto layer (likely in
  `net_rim_ssl_www`).
- Do WebView-level HTTPS resources (images, JS, CSS from HTTPS origins)
  load, or only the top-level navigation?

---

## 6. One-line summary

S207 omitted D1–D3 entirely and substituted 16 code-site operand rewrites
using 1098-shape indices (`0x7310`, `0x98ed`) that have no counterpart in
342's classref/memberref space; those rewrites fault during TLS stack init,
closing the socket before `ClientHello`. S208 should drop those 16
rewrites, re-adopt S195's D1–D3 data patches with a two-page runtime
scanner (markers `66 0c 73 68…` @ page1+0x200 and `2a 36 67 00…` @ page6+
0x100, uniqueness verified), and, before enabling the explicit-IV
decryptor, audit the 44-byte payload at code `0x205f` for an extra
`arraycopy(plain,16,plain,0,len-16)` that would strip 16 plaintext bytes
from the Finished record.
