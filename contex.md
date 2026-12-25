# Context Snapshot — BB 9900 TLS 1.2/HTTPS Patch Work

**Timestamp:** 2026-12-24 18:55:12 UTC (WET, +0000)  
**Working directory:** `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`  
**Full path of this file:** `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/contex.md`

---

## 1. Objective

Get **real system-wide TLS 1.2 / HTTPS** working on a stock BlackBerry Bold 9900 (BB 9900) running OS 7.1.0.342, in stock apps (browser/email), including modern public HTTPS servers and a Tailscale Funnel → NAS endpoint, with a reboot-persistent one-tap `/reentry`.

Immediate technical focus at snapshot time:

1. **SNI support**: add a `server_name` extension (type `0x0000`) to the stock `SSLHandshakeProtocol.clientHello` ClientHello.
2. **Modern cipher suite support**: add `0x003C` (`TLS_RSA_WITH_AES_128_CBC_SHA256`) next, then consider `0x009C` (`TLS_RSA_WITH_AES_128_GCM_SHA256`).
3. **Modern CA trust store**: deferred until SNI + cipher suites land.

This must be actual patches to the stock TLS stack — not a proxy or middlebox workaround.

---

## 2. Hard Safety / Environment Constraints

- Never `open("/services/*")` on device.
- Never `stat`/open `/media/*` on device.
- Never `readdir()` `/dev/*`.
- Never `mmap /dev/graphics/driver` with non-zero offset.
- On-device use `/sys/media/mmc` or `/tmp/...` mount-node aliases.
- Offline static analysis may access host files read-only under `/media/skinnie/...`.
- Keep HTTP staging + watchers servable.
- Shared sync: **MAIN edits only its own `AGENT_SYNC.md` section**; Claude is read-only/offline.
- Stub scratch limit: **`sc.length <= 360` instructions / <= 1440 bytes**; stages must enforce it.
- Do not blindly poke identity/device high regions; do not read/corrupt arbitrary flash/code pages.
- Target actual stock TLS 1.2/HTTPS, not proxy/middlebox workaround.

Network/device:
- Phone Wi-Fi IP: `192.168.1.68`
- Host IP: `192.168.1.75`
- USB attached device: `0fca:8004`
- Host staging server: `http://192.168.1.75:8080`
- Local TLS test servers on host: `:8443` (SNI-required), `:8444` capture, `:8445` TLS 1.2 app data test.
- Device boot #13 is alive and patched.

---

## 3. Current Working State (Boot #13)

### Working TLS 1.2 stack

Stock TLS 1.2 with AES128-SHA (`0x002F`, HMAC-SHA1, CBC) works end-to-end:
- TLS 1.2 PRF / Finished verified: `dig sha256`, `mac sha1`, `iv 16 explicit`, `macok True`, `vdmatch True`, Finished `len=64`.
- Multi-record application data works.
- Verified XHR status 200 from `https://192.168.1.75:8445` with CORS header:
  `S260_POST_XHR2_OK status=200`.
- Server `:8445` logged full HTTP GET across multiple records, `TLS_OK`, `SENT_OK`, clean close.

### Working code patches (boot #13 addresses)

Fresh boot after S248; boot #13 scan bases:

- `P2 = 0x45203000`
- `P5 = 0x45202000`
- `P6 = 0x45ba8000`
- `P8 = 0x451ff000`
- `D1 = 0x436dc000`
- `D6 = 0x43a4e000`
- Descriptors: P8 `0x451`/`0x1144`, P5+P2 `0x452`/`0x1148`, P6 `0x45b`/`0x116c`, D1 `0x436`/`0x10d8`, D6 `0x43a`/`0x10e8`.
- Fingerprint: `0x451ff100 == 0x57027fbc`.
- `generateEncryptor = P6 + 0x537 = 0x45ba8537`.
- `SSLBlockDecryptor.read = P2 + 0x1ef = 0x452031ef`.

**Critical extent rule:** Patch only the true method extents. Earlier oversized writes corrupted adjacent method headers and caused pre-ClientHello failures/reboots.

- `generateEncryptor` true extent = **59 bytes** at `0x45ba8537..` (`0x63a7..0x63e1` logical).
- `SSLBlockDecryptor.read` true extent = **51 bytes** at `0x452031ef..` (`0x205f..0x209d` logical).
- Leave all following bytes/method headers untouched.

**Working ENC_v6 (59 bytes exact):**
```
0e671cde7c5741a00db90e46cf671a060e0663021b671cde78cf41d5de11671ad5de10de11b9030fcfb90529cf4106057b5102671a06030915031b
```
Behavior:
- `getEncryptorEngine()` null → stock plain path `new EncryptorOutputStream`.
- Engine non-null → `state.getIV()`; duplicate IV; call `engine.setIV(iv)` via `invokevirtual_short`; write `iv.getData()` to `_writeStream`; construct stock `BlockEncryptor(TLSBlockFormatterEngine(engine), _writeStream)`.
- `invokevirtual_short` on the interface-typed engine works on this VM: actual class `AESCBCEncryptorEngine` has `setIV` at slot 4.
- Current implementation resets each record IV to `state.getIV()` (functional explicit IV but not random per record).

**Working DEC (51 bytes exact):**
```
0e670040393ade17513b24ff9d23670240de0d51234f3924107a504039403aacb2780201393b24107c9bec3b24107c1824ff18
```
Behavior:
- Decrypts wire fragment with engine chaining IV, discards first 16-byte garbage block (`b[i]=b[i+16]`, return `len-16`).

**Cache maintenance used after code writes:**
- `DCCIMVAC` (`0xEE074F3E`) over target cache lines
- `DSB`
- `ICIALLU` (`0xEE070F15`)
- `DSB`
- `ISB`
- Restore section permissions and `TLBIALL`.

### Fresh-boot scanning caveat

- P2/P5/P8 TLS code pages may be demand-paged after fresh reboot.
- Before scanning on a fresh boot, trigger a `:8445` handshake so P2/P5/P8 TLS code pages are faulted in.
- Scan-only stages must not write.
- Bases/addresses can change across reboots; always rescan and verify fingerprint/markers before patching.
- On-device memory patch mechanism uses `B[15000]=(DBUF*MIN)` and restores object cells; see `stage260_body.js` for leak/double/NaN primitives.

---

## 4. Servers / Staging Currently Running (as of snapshot)

Host PIDs verified earlier:

- `dyn_server.py` HTTP staging + `/b` beacon server on `:8080` — PID `70670`
- `raw_tls12_capture.py` on `:8444` — PID `79408`
- `tls12_server_8445.py` on `:8445` — PID `17455`
- `sni_server_8443.py` on `:8443` — PID `54567`

Live files:
- `/tmp/opencode/web/reentry.html` — currently serves **S260** stage (live patched stage for boot #13).
- `/tmp/opencode/web/dyn_server.py` — HTTP stage server + `/b` beacon endpoint.
- `/tmp/opencode/web/t2.html` — public HTTPS image-load probe page.
- `/tmp/opencode/stage260_body.js` — current S260 stage body (full working patch/scaffold).
- `/tmp/opencode/tls12/sni_server_8443.py`, `/tmp/opencode/tls12/sni_server.log`
- `/tmp/opencode/tls12/tls12_server_8445.py`
- `/tmp/opencode/tls12/raw_tls12_capture.py`

Fallback if reentry page stalls:
- `http://192.168.1.75:8080/reentry?force=1`
- or reload page once.

---

## 5. SNI Patch Design — What Is Known

### ClientHello disassembly and extension block

Full disassembly:
- `/tmp/opencode/dis_SSLHandshakeProtocol_clientHello_2f5e.txt`
- `/tmp/opencode/clientHello_fix.txt`

`SSLHandshakeProtocol.clientHello` logical range starts `0x2f5e`; main code ends around `0x31b5`, exception handlers/trailer through roughly `0x3200`; next method starts `0x3209`.

Stock extension block observed around `0x315b..0x31a4`:

- At `0x315b`: `aload_0_getfield field=24`; `ifeq -> 0x31a5`.
- If `field24` true, stock code emits only renegotiation_info:
  - local 6 = `field25 == null ? 0 : field25.length`
  - writes extension block total length etc using helper `invokestatic_lib 0x0805415071` (writes big-endian short to DataBuffer).
  - writes extension type `0x0000ff01` (`renegotiation_info`)
  - writes length `n+5`? / inner `n+1`? per disassembly
  - writes payload `field25` if nonzero, otherwise one zero byte.
- At `0x31a5`: `aload_0; aload_1; invokevirtual_short slot=29 argc=2` — final record/handshake write call with buffer.
- `clientHello` returns at `0x31b5`; catches at `0x31b6..`.

Stock behavior summary:
- No SNI (`server_name`) extension is emitted.
- No session ticket / signature_algorithms / other modern extensions.
- Renegotiation extension is emitted conditionally when `field24` is true.
- Cipher suite list comes from an array and is written earlier; static SCSV can be appended at `0x3132` (`field27` check / `TLS_EMPTY_RENEGOTIATION_INFO_SCSV`).

### Hostname source

`SSLRecordProtocol.getDomainName` logical `0x60fe..0x610c` (15 bytes):

```
enter_narrow
aload_0_getfield field=17
ifnull 0x610a
aload_0_getfield field=17
invokevirtual 01050001  // URL.getHost
areturn
0x610a: aload_0_getfield field=16
areturn
```

`SSLHandshakeProtocol` has `field20` = parent `SSLRecordProtocol`. So hostname can be obtained from `this.field20.getDomainName()`.

`SSLHandshakeProtocol` field mapping (matches 342 raw uses in clientHello, from reference source):
- `field20` = `_recordProtocol`
- `field24` = `_secureRenegotiation` (controls extension block)
- `field25` = `_clientVerifyData` (payload used for renegotiation_info, null on initial handshake → empty)
- `field26` = `_serverVerifyData`
- `field27` = `_initialHandshake` (controls SCSV append at `0x3132`)

Note: `SSLRecordProtocol` raw bytecode field numbers appear offset by inherited fields relative to source declaration order: raw `field16` = `_domainName`, raw `field17` = `_connectionURL` (getDomainName checks URL field17 first, else domainName field16). Verify field numbers from actual bytecode rather than assuming source order.

### SNI wire format

RFC 6066 §3 `server_name` extension:
```
00 00                  // extension_type = server_name (0)
00 LL LL               // extension_data length (= 5 + hostname_len)
00 ll ll               // server_name_list length (= 3 + hostname_len)
00                     // name_type = host_name (0)
00 hh hh               // host_name length
<hostname bytes>
```

Total extension bytes on wire = 4 + extension_data_len = 9 + hostname_len. Hostname length max 255 per list; typical domains fit.

Example `www.google.com` (14 bytes): `00 00 00 13 00 11 00 00 0e <14 bytes>`.

Need decide exact bytecode layout:
- Option A: in-place rewrite of stock extension block at `0x315b..0x31a4` to always (or when needed) append SNI extension using `field20.getDomainName()`, `String.getBytes()`, `DataBuffer.writeByte`/`writeShort` or helpers, preserving renegotiation_info if needed.
- Option B: code cave / helper redirect called from `clientHello` to emit SNI plus existing extensions.
- Must account for extension-block total length field, extension inner lengths, and the fact that stock writes total extension length at the beginning.
- Must not overflow into adjacent method/header; keep within safe method extent or use a code cave / helper.

### CRITICAL unresolved item: `invokevirtual_short` encoding / slot mapping

We were actively resolving this when snapshot was taken. Do **not** write SNI patch bytes until verified.

Observations from 342 bytecode and 1098 reference source:

- Opcode `0xde` is `invokevirtual_short`, 2 bytes total: `[0xde, b]`.
- Simple interpretation used by existing disassembler:
  - `slot = b >> 2`
  - `argc` printed as `(b & 3) + 1`

But this appears wrong / incomplete:

1. **Argument count:** Stack trace analysis suggests low 2 bits are the number of explicit arguments (0..3), **not** plus-one.
   - Example `updateConnectionState` at `0x48a6`: raw `de 5f` → `b = 0x5f`, low bits = 3. Stack before call: `aload_0` (receiver), `aload_0`/field?/... after accounting for the following `putfield`, the call consumes receiver + 3 explicit args. `b & 3 == 3` matches 3 args. Existing disassembler printed `argc=4` (off by one).
   - `de 4c`: low bits 0 → no explicit args.
   - `de 51`: low bits 1 → one explicit arg (`bipush 28`).
   - `de 5f`: low bits 3 → 3 explicit args.

2. **Slot mapping contradictions / uncertainty:**
   - `getCipherSuites` in `clientHello`: raw `de 44`; `0x44 >> 2 = 17`; class layout JSON has `getCipherSuites` at virtual index 17. Seems direct.
   - `getKeyExchangeAlgorithm`: raw `de 54`; `0x54 >> 2 = 21`; result is cast to `SSLAlertProtocol` (so call must be `getAlertProtocol`, which layout JSON lists at index 20). That suggests some offset or different slot decoding.
   - `updateConnectionState` at `0x48a6`: raw `de 5f`; `0x5f >> 2 = 23`; reference 1098 source labels this `.virtual_23`; call has 3 args and result stored to `field11` (`_masterSecret`), so likely a `generate*Secret` method, not layout JSON index 23 (`read`). Suggests either 342 vs 1098 vtable ordering differs, or layout JSON name/index mapping or slot decode has a subtlety.
   - `SSLRecordProtocol.serverHello` call at `0x32e0`: raw `de e1`; `0xe1 >> 2 = 56`, low=1; method likely related to cipher suite processing, but layout JSON index 45 is `setCipherSuite`, etc.

Possible explanations to investigate:
- `b >> 2` gives slot number but runtime class vtable includes inherited/superclass/interface slots or another table; layout JSON virtual indices may not equal runtime `invokevirtual_short` slot values.
- `b` may encode a 6-bit method index relative to a per-class or per-opcode base, or low/upper bits differently.
- 342 layout JSON method names/indices may not match runtime vtable slot order exactly (parser/order issue or 342 vs 1098 differences).
- Need inspect actual coddec/VM source or test with a diagnostic stage; find opcode handling for `0xde` in coddec compiler/decompiler or write tiny runtime probes.

Important reference files:
- `/tmp/opencode/analysis_backup/dis342.py`
- `/tmp/opencode/analysis_backup/dis342b.py`
- `/tmp/opencode/analysis_backup/fixups.json`
- `/tmp/opencode/dis_SSLHandshakeProtocol_<init>_4f1d.txt`
- `/tmp/opencode/dis_SSLRecordProtocol_getDomainName_60fe.txt`
- `/tmp/opencode/dis_SSLHandshakeProtocol_getCipherSuites_48f1.txt`
- `/tmp/opencode/dis_SSLHandshakeProtocol_getRawCipherSuites_492f.txt`
- `/tmp/opencode/dis_SSLHandshakeProtocol_serverHello_323b.txt`
- `/tmp/opencode/dis_SSLCipherSuites_<clinit>_29dd.txt`
- `/tmp/opencode/dis_SSLHandshakeProtocol_updateConnectionState_4891.txt`

Also need map needed helper methods and their virtual slots/encoding:
- `SSLRecordProtocol.getDomainName`
- `String.getBytes()` (fixup exists: `java.lang.String.getBytes` targets code offsets `[7756, 7952, ...]`)
- `DataBuffer.writeByte(int)` and `DataBuffer.writeShort(int)` / helper static routines:
  - `invokestatic_lib 0x0805415071` — likely writes big-endian short to DataBuffer (used around extension length and earlier fields)
  - `invokestatic_lib 0x0805416a71` — used near start of clientHello (`buf`, `0`)
  - `invokestatic_lib 0x0805419271` — used for error/alerts/other helpers
  - Need resolve these via fixups/class#64 routine mapping.
- `DataBuffer` methods in fixups include `write`, `writeByte`, `writeShort`, etc. `DataBuffer.write(int)` fixup targets `[12140, ...]`; writeByte `[12570, 12626, ...]`; writeShort `[45108, 45352]`.

### Runtime address mapping for `clientHello`

- Module `net_rim_crypto-10` logical code loaded in P2/P5/P8 sections (P2 base `0x45203000`, etc.).
- Need compute exact runtime address of logical `clientHello` / extension block before writing.
- Prior tentative mapping: logical `0x2f5e` likely maps into P2 base (`0x45203000`) with module section mapping; tentative runtime `0x452040ee` if offset `0x10ee`? **Verify before writing.**
- Must confirm section mapping/base for the code page containing `clientHello`, e.g. compare known logical/runtime addresses of already-patched methods:
  - `generateEncryptor` logical `0x63a7` → runtime `0x45ba8537` (P6 + `0x537`).
  - `SSLBlockDecryptor.read` logical `0x205f` → runtime `0x452031ef` (P2 + `0x1ef`).
- Derive exact runtime address of any SNI patch site from these mappings and check it reads back matching bytes before write.

---

## 6. Cipher Suite `0x003C` / `0x009C` Analysis

### `0x003C` — `TLS_RSA_WITH_AES_128_CBC_SHA256`

Architecturally same record form as `0x002F` (`TLS_RSA_WITH_AES_128_CBC_SHA`) except:
- key expansion: MAC keys are 32 bytes each instead of 20 (2 × 32 = 64 bytes total extra for both directions)
- record MAC: HMAC-SHA256, 32 bytes output vs HMAC-SHA1 20 bytes
- block cipher/padding unchanged (AES-128-CBC, block size 16)

Evidence:
- Earlier analyze3 with existing patched digests retargeted to SHA256: `dig sha256`, `mac sha256`, `maclen 32`, `iv 16 explicit`, `macok True`, `vdmatch True`.
- Existing working HMAC path uses keyed SHA-1 originally; digest classrefs D1-D3 have been retargeted to SHA256 in earlier work, so HMAC compute should be SHA256 if digest selection and key length handled properly.
- Need:
  1. Append `0x00 0x3C` to ClientHello cipher-suite list or supported/default suite tables. Suite list is generated in `SSLHandshakeProtocol.getCipherSuites` from `SSLCipherSuites.getPriority()` and is written by `clientHello`; can append in `clientHello` or extend suite tables.
  2. ServerHello acceptance: accept server-selected `0x003C` and route selection to proper key/MAC/IV setup. Investigate suite-validation in `serverHello` and `SSLCipherSuiteFactory` (e.g., 0x003C maps to RSA key exchange + AES128 CBC + SHA256 MAC).
  3. Key expansion: ensure client/server write MAC keys allocated/expanded as 32 bytes for `0x003C`, rather than 20.
  4. MAC length constant in record path: find where `20` (`0x14`) is assumed for MAC length/MAC key allocation; make `0x003C` use 32 (`0x20`).
  5. Pad/MAC computation should naturally use SHA-256 digest if digest selection from suite chooses it. Need verify `SSLDigest`/HMAC construction for suite.
- Key code files to disassemble:
  - `SSLCipherSuites` `<clinit>` at `0x29dd` initializes suite lists; `getPriority` at `0x28d6`, `addCipherSuite`, `notSupported`, `export`.
  - `SSLHandshakeProtocol.serverHello` at `0x323b` selects cipher suite and validates supported suites.
  - `SSLHandshakeProtocol.serverCertificate` at `0x3521`, `serverKeyExchange` at `0x3621`; `generateKeyMaterial`/`generateMasterSecret` at `0x4857` etc.
  - `SSLCipherSuiteFactory` methods (`getConnectionState` at `0x20db`, update read/write at `0x22b9`/`0x23cf`, `newMAC` at `0x24ef`).
  - `SSLConnectionState` fields/setters (`getCipherKey`, `getIV`, engine getters/setters at `0x2c5f..0x2cac`).
  - Record MAC length paths in `SSLRecordProtocol.write`/`read`, `SSLBlockEncryptor` equivalents.

### `0x009C` — `TLS_RSA_WITH_AES_128_GCM_SHA256`

- Requires AEAD GCM record layer, no HMAC/CBC:
  - 12-byte nonce (4-byte implicit salt + 8-byte explicit IV/counter)
  - 16-byte auth tag
  - record length = `8 + plaintext_len + 16`
- Much larger patch than `0x003C`; **defer** until SNI and `0x003C` work. Most target sites (GitHub, example.com, Google, Cloudflare) accept `0x003C` or already accept `0x002F`.

### Public HTTPS probe results (from `t2.html`)

Earlier public image-load probes:
- `example.com` — ❌ fails without SNI
- `github.com` — ❌ rejects `AES128-SHA` (`0x002F`); accepts `AES128-SHA256` (`0x003C`) and `AES128-GCM-SHA256` (`0x009C`)
- `google.com` — ✅ loads with `0x002F`
- Cloudflare-hosted host — ✅ loads with `0x002F`
- Apple — ✅ loads with `0x002F` (after accepting one browser cert warning)
- Wikipedia — ❌ fails (SNI/no-SNI host issue)
- Local `:8443` SNI-required server:
  - no-SNI connection rejected with `CALLBACK_FAILED`
  - SNI ClientHello accepted by test server

Remaining blockers:
1. SNI in ClientHello (affects example.com/wiki/SNI-required vhosts)
2. `0x003C` support (affects GitHub)
3. `0x009C` optional later
4. Modern root CA trust updates (some hosts work; others show untrusted/warnings)
5. Per-record random explicit IV (current ENC_v6 resets to state IV; functionally valid TLS1.2 but not random)

---

## 7. Code Cave / In-Place Patch Notes

- Preferred original plan in Claude/MAIN sync was:
  - Option c: find unused method body with ≥80 bytes slack, patch one helper call / cave to emit extensions.
  - Alternatively rewrite stock extension block in place at `0x315b..0x31a4` or use code cave.
- `clientHello` true method extent/method region must be measured precisely before patching (especially because next method `removeSession` begins at `0x3209`, and exception handlers/trailer exist between `0x31b5` and `0x3200`).
- Need list of methods in `net_rim_crypto-10` with ≥80 bytes dead space/trailing padding for a code cave. Not yet produced in this snapshot.
- The S260 stage scaffold shows how to:
  - allocate page-aligned writable/executable scratch (`V`, `P`, `SHELL`, `STUB`)
  - temporarily change MMU section descriptors P8/P2/P6 to writable, flush TLB
  - patch target pages, flush D-cache/I-cache, restore descriptors
  - run ARM stub in scratch memory and report status/marker bytes via beacons.
- If adding a code cave in module code pages, must respect section permissions/descriptors and cache flush; don't corrupt adjacent methods.

---

## 8. Files and Artifacts

### Host workspace / repo

Repo: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`  
Git branch/log state at snapshot:
- Latest commit: `f165410 Document real public HTTPS probe results (Google/Cloudflare/Apple load; SNI/cipher blockers)`
- Earlier commits: `1c3d751`, `0e1bef2`, `bda0f01`, `102c045`
- Local modifications: `astra_out_js/AGENT_SYNC.md` (uncommitted edits)
- Untracked files: `20261217_200919.jpg`, `unnamed.jpg`, `test_ca/ca.srl`

Key repo files:
- `FINDINGS_2026-12-24.md` — milestone write-up (updated in `f165410`)
- `astra_out_js/AGENT_SYNC.md` — shared sync log
- `astra_out_js/tls342_layout_report.json` — class/method layout report for `net_rim_crypto-10` 342
- `tls342/net_rim_crypto-10_342_code.bin` — extracted logical code section
- `tls342/net_rim_crypto-10_342_data.bin` — extracted data
- `tls342/net_rim_crypto-10_342_logical.cod` — logical cod image
- `cert_dump/modern_certs/` — modern cert/CA material
- `NOTES.md` — Trusted Key Store research (data store record 0x7e, DB 125; prior import attempts silently ignored)

Reference decompiled source (module net_rim_crypto-10 refbump 1098):
`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec/decompiled/tmp/claude-1000/s/190104862997/scratchpad/crypto_sibs/net_rim_crypto-10/refbump/net/rim/device/api/crypto/tls/ssl30/`
- `SSLHandshakeProtocol.java`
- `SSLRecordProtocol.java`
- `SSLCipherSuites.java`
- `SSLCipherSuiteFactory.java`
- `SSLConnectionState.java`
- `SSLBlockDecryptor.java`
- etc.

Coddec sources / VM opcode source:
- `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec/src/net/rim/tools/compiler/vm/Opcodes.java`
- Opcode names: `0xde = invokevirtual_short`, size 2.
- Need locate actual compiler/VM handling of `invokevirtual_short` to decode operand fully.

### `/tmp/opencode` runtime artifacts

- `/tmp/opencode/stage260_body.js` — current working S260 stage body (contains S260_LEAK, memory primitives, boot #13 addresses, ENC_v6/DEC patch, stub mechanism, checks, beacons).
- `/tmp/opencode/web/reentry.html` — live staging page currently serving S260.
- `/tmp/opencode/web/dyn_server.py` — HTTP staging + `/b` beacon.
- `/tmp/opencode/web/t2.html` — public HTTPS probe page.
- `/tmp/opencode/tls12/sni_server_8443.py` — SNI-required TLS 1.2 test server (`:8443`); log `sni_server.log`.
- `/tmp/opencode/tls12/tls12_server_8445.py` — TLS 1.2 server (`:8445`).
- `/tmp/opencode/tls12/raw_tls12_capture.py` — capture server (`:8444`).
- `/tmp/opencode/dis_*` — disassemblies for SSL/TLS/suite classes.
- `/tmp/opencode/clientHello_fix.txt` — fixup-annotated ClientHello disassembly.
- `/tmp/opencode/analysis_backup/fixups.json` — resolved fixup map.
- `/tmp/opencode/analysis_backup/dis342.py`, `dis342b.py` — disassemblers/parsers.
- `/tmp/opencode/analysis_backup/` — backup of analysis scripts/artifacts.

### Agent/subagent state

- Claude subagents `ses_d56b5c7b4ffefNOaA3nfCQjmHa` and `ses_d56bab79cffe4LNOTzgvW7sWGp` errored with `OpenCode Go weekly usage limit reached`.
- No subagents currently available; continue directly.
- Shared sync note: MAIN should update its own AGENT_SYNC section only.

---

## 9. Useful Compile/Decode Details Learned in Latest Session

- Class virtual method layout report for 342 lists virtual methods with `code_offset`; e.g., `SSLHandshakeProtocol`:
  - `0x2eee helloRequest`, `0x2f5e clientHello`, `0x3209 removeSession`, `0x323b serverHello`, `0x3521 serverCertificate`, `0x3621 serverKeyExchange`, `0x3abc serverCertificateRequest`, `0x3b49 serverHelloDone`, `0x3b7d clientCertificate`, `0x3e90 clientKeyExchange`, `0x401f clientCertificateVerify`, `0x4228 changeCipherSpec`, `0x4277 finished`, `0x451e generateKeyMaterial`, `0x4746 generatePremasterSecret`, `0x4857 generateMasterSecret`, `0x4891 updateConnectionState`, `0x48f1 getCipherSuites`, `0x492f getRawCipherSuites`, `0x4947 connect`, `0x4a62 getLocalVersion`, `0x4a77 checkCipherSuites`, `0x4ac4 updateHash`, `0x4afe read`, `0x4bb5 write`, `0x4c07 setOverrideConnectionOptions`.
  - `SSLRecordProtocol` includes: `0x57b6 initialize`, `0x5838 connect`, `0x5870 read`, `0x5c59 peekForAlert`, `0x5ce8 write`, `0x5d15 write`, `0x5f04 flush`, `0x5f1e macHeader`, `0x5f41 close`, `0x5f9e/0x5fc4 closeInput`, `0x5fd6 closeOutput`, ... `0x60a6 getAlertProtocol`, `0x60b1 getChangeCipherSpecProtocol`, `0x60c7 getPendingRead`, `0x60d2 setPendingRead`, `0x60e8 getRemoteVersion`, `0x60f3 setRemoteVersion`, `0x60fe getDomainName`, `0x611b getKeyExchangeAlgorithm`, `0x614b getProtocol`, `0x6159 getLocalVersion`, `0x6165 getCipherSuite`, `0x6170 getDisableCbcVulnerabilityCounterMeasures`, `0x617b createNewHandshakeProtocol`, `0x618e setState`, `0x6199 setClientMode`, `0x61a4 getClientMode`, etc.
- `SSLRecordProtocol.getDomainName` at `0x60fe`:
  - `ifnull 0x610a` checks URL field17; calls `URL.getHost` with direct `invokevirtual` `01050001`; returns field16 (`_domainName`) otherwise.
- `SSLHandshakeProtocol.getLocalVersion` at `0x4a62`: `ireturn_sipush 0x0300` (768 decimal; `0x0300` represents SSL 3.0/TLS 1.2 version constant in this stack).
- `SSLRecordProtocol.getLocalVersion` at `0x6159` also returns `0x0300`.
- `SSLCipherSuites.<clinit>` at `0x29dd` initializes multiple suite arrays via `arrayinit` and static fields; `getSupportedCipherSuites` and other supported-list functions branch on option store flags.
- `SSLHandshakeProtocol.getCipherSuites` at `0x48f1` takes `SSLCipherSuites.getPriority()` int[], multiplies length by 2, converts each int to two bytes high/low, returns byte[].
- Direct `invokevirtual` instructions (opcode `0x01`, 4 bytes) carry fixups identifying exact target `class.member` (e.g., `DataBuffer.write`, `DataBuffer.writeByte`, `TLSOptionStore.getSessionResumption`, `URL.getHost`). Use `fixups.json` / `clientHello_fix.txt` to resolve them.
- `invokestatic_lib` (opcode `0x08`, 5 bytes) has embedded `05 41 xx xx` style target; fixups or class#64 routines needed to identify exact helper signatures.
- Important: `stage260_body.js` demonstrates working memory patch framework and boot #13 addresses; do not reuse outdated fresh-boot addresses from earlier stages, rescan/verify first.

---

## 10. Immediate Next Steps

1. **Resolve `invokevirtual_short` encoding and runtime slot mapping.**
   - Inspect coddec/VM code for opcode `0xde`, or run a tiny diagnostic stage on boot #13 to test calls to known methods.
   - Confirm explicit argc bits (likely `b & 3` = 0..3 explicit args, not `+1`).
   - Explain slot discrepancies (e.g., `getAlertProtocol` vs raw slot21; `generateMasterSecret`/slot23 vs layout JSON; `serverHello` raw slot56).
   - Map exact slots for:
     - `SSLRecordProtocol.getDomainName`
     - `String.getBytes()`
     - `DataBuffer.writeByte` / `writeShort` / `write` / constructor
     - static helpers `0x0805415071`, `0x0805416a71`, `0x0805419271`.
   - Verify `String.getBytes()` virtual fixup target slots; `fixups.json` shows `routineFixups java.lang.String getBytes` at targets `[7756, 7952, 27644, 27844, 33777, 33901, 34144, 34355, 34415, 34502, 34566, 34720, 45625, 45747, 47096, 47128, 48278]` and a few `virtualRoutineFixups` in other classes.
2. **Compute exact runtime address of `clientHello` extension block / chosen code cave target from boot #13 bases**, confirm source bytes match disassembly before writing. Check P2/P5/P8 section base/descriptor mapping carefully.
3. **Design SNI bytecode patch** (in-place or cave) that:
   - gets hostname from `field20.getDomainName()`
   - converts to bytes (`String.getBytes()`)
   - emits `server_name` extension type `0x0000`, correct extension_data length, list length, name type 0, hostname length, hostname bytes
   - preserves proper extension block total length and existing renegotiation behavior/SCSV where needed
   - fits within verified method extent/cave and does not disturb adjacent method headers.
4. **Prepare next stage (`S261`)** using boot #13 bases, fingerprint `0x451ff100=0x57027fbc`, `sc.length <= 360`, restore sections and cache flush, verify patch readback and status slot.
5. **Test SNI stage**:
   - Local `:8443` SNI-required server must accept; no-SNI connection should still fail.
   - Public `https://example.com/favicon.ico` / `t2.html` probe should load instead of failing.
   - Check `sni_server.log` and `/b` beacons.
6. **Implement `0x003C` support**: suite offer/accept + SHA256 HMAC/MAC key sizes; test `https://github.com/favicon.ico`.
7. **Optional later:** `0x009C` AES-GCM, per-record random IV, modern CA trust store.
8. **Update docs/sync**:
   - Update `FINDINGS_2026-12-24.md`, MAIN section of `astra_out_js/AGENT_SYNC.md`.
   - Commit/push to `main` + `session/2026-12-01-crypto-swap` as appropriate.
   - Keep staging server and watchers running.

---

## 11. Commands / Environment Reminders

- Host shell date/time at snapshot: `2026-12-24 18:55:12 UTC` / WET.
- Use `/tmp/opencode` for working artifacts.
- Device is at `192.168.1.68`; host at `192.168.1.75`; USB `0fca:8004`.
- Browser stage URL: `http://192.168.1.75:8080/reentry`; fallback `?force=1`.
- Beacons log to `dyn_server.py` `/b`; use unique timestamp query params and inspect server logs.
- For public endpoint image probes, no-CORS image loads work; duplicate onload/onerror beacons are benign.
- BlackBerry browser may drop timer-driven `location.replace`; keep visible reload/fetch links on staging pages.

---

## 12. Snapshot Accuracy Note

This file captures all relevant context from the conversation up to **2026-12-24 18:55:12 UTC**, including prior checkpoint summary and the latest static-analysis session. Some `invokevirtual_short` slot/value conclusions were still under active investigation; treat that section as unresolved and verify on-device/static sources before committing patch bytes. Device boot #13 state and server PIDs are as last confirmed; re-verify if significant time has passed or phone rebooted.

---

## STATUS UPDATE — 2026-12-25 03:15 UTC

**Current verified result:** stock BB 9900 OS 7.1.0.342 TLS 1.2/HTTPS works end-to-end
in the stock Browser on a patched boot:
- TLS 1.2 SHA-256 PRF/Finished, explicit-IV record enc/dec
- SNI v5 + `signature_algorithms` (`000d 0004 0002 0401`)
- AES128-SHA256 suite `0x003C` (literal `SHA256` header fix at D1+0xab0/0xab4)
- `verifyServerCertificate` bypass (`0e 22 -> 0e 1f`)
- Verified probes: local SNI `:8443`, plain `:8445`, Cloudflare, Google, GitHub OK
  (`S287/S288/S289/S292_STATUS st=600d0001`, `S290_*_OK`, `S290_DONE`).
- Patches are RAM-only; after reboot run `/reentry` (server `:8080`) and reopen tab if
  browser closes mid-chain.

**One-tap status:** merged mega stub and relocated baseline caused phone shutdown
(execution outside page `V` unsafe). Sequential one-page stubs currently fail at the
2nd trigger's `writeDB` (post-trigger C/D re-arm issue); see
`TASKS_FOR_CLAUDE_REARM_CRASH_2026-12-25.md`. Proven multi-stage flow committed in
`staging_web/`; latest findings in `FINDINGS_2026-12-24.md`; Claude reports in
`astra_out_js/CLAUDE_*.md`.

**Still open:** one-page reliability, ECDHE/ECDSA suites (Wikipedia-class hosts),
trust narrowing/modern roots, email/other-app HTTPS testing.
