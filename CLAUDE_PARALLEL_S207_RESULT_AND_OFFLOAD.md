# Claude Parallel Offload — BB9900 TLS 1.2 + HTTPS (post-S207)

**Status timestamp:** 2026-12-23 23:54 WET  
**Owner split:** Main agent owns the live device, `/tmp/opencode/web/reentry.html`, `state.json`, `beacons.log`, the HTTP servers on `8080/8444/8445`, and all live memory patching. Claude should work **offline/read-only** and return findings or draft plans only.

---

## 1. Hard constraints

On-device / exploit rules (do not propose changes that violate these):

- Never `open("/services/*")`.
- Never `stat` or open `/media/*` on the device; use `/sys/media/mmc` or a `/tmp/...` mount-node alias.
- Never `readdir()` `/dev/*`.
- Never `mmap("/dev/graphics/driver")` with a non-zero offset.
- Keep the HTTP server and watcher active; do not restart them without need.
- Do not reset/overwrite `state.json` except for deliberate deployment recovery.
- Keep offline static analysis under `astra_out_js/`.
- Do not read mapped high device/identity regions blindly.
- Do not tell the user to replace the live TLS client with a proxy/middlebox workaround; target is real stock TLS 1.2/HTTPS.

---

## 2. Current result (S207)

Deployed stage source: `/tmp/opencode/stage207_body.js`  
Live page: `/tmp/opencode/web/reentry.html`  
Beacon log: `/tmp/opencode/web/beacons.log`

S207 ran twice on the current boot:

- `23:49:55`–`23:49:57`
- `23:52:26`–`23:52:28`

Both runs completed the kernel patch shellcode:

- `S207_STATUS magic=5343414e st=600d0001`
- `base=4c924000 self=4c941421 d45b=45b0f42e d45c=45c0f42e`

Current boot code-page physical bases (from S206, fingerprinted by S207):

- `P2 = 0x45b74000`
- `P5 = 0x45b73000`
- `P6 = 0x45c8a000`
- `P8 = 0x45bae000`

S207 applied **all code patches**:

- version `0301 -> 0303`: code offsets `0x8839`/`0x8c61`
- finished seed length/offset: `0x83d4/0x83e3/0x8450/0x845f`
- TLSPRF NOP: `0x8937`
- full-secret PRF patches: `0x897b/0x8987`
- digest class/constructor reroute: page5 `0xb6..0xf7`, page8 `0xb3e/0xb43/0xb55/0xb5a`
- explicit-IV patches:
  - `SSLRecordProtocol.generateEncryptor` at code `0x63a7` -> `0x45c8a537`
  - `SSLBlockDecryptor.read(byte[],int,int)` at code `0x205f` -> `0x45b741ef`

**S207 failure symptom:** both post-patch HTTPS triggers open TCP connections to `8444` and `8445`, then close before sending any `ClientHello`. Logs show immediate EOF:

- `/tmp/opencode/tls12/capture.log`:
  - `CONN ('192.168.1.145', 49248) 2026-12-23 23:49:57.251537`
  - `CONN_ERR EOFError('eof')`
  - repeated at `23:52:28.374797`
- `/tmp/opencode/tls12/server8445.log`:
  - `accept ('192.168.1.145', 49164)`
  - `TLS_ERR ... SSLEOFError ... EOF occurred in violation of protocol`

### Most likely root cause

Reboot erased the **live data patches D1–D3**. S207 re-applied only code patches and **omitted** the data identifier/classref patches that were present in the earlier successful boot.

Prior working sequence before reboot:

1. S195 applied version/finished/NOP code patches plus data patches:
   - overwrite harmless data string at runtime mapping for data offset `0x15ad` with encoded `SHA256Digest\0`:
     `53 48 41 32 35 36 44 b1 65 1b 00`
   - repoint classref[15] and classref[16] `clsName` fields to `0x15ad`:
     write `ad 15` at each classref field.
2. S202/S203 rerouted digest code operands/constructors to `SHA256Digest`.
3. TLS 1.2 handshake then captured successfully, including P_SHA256 key schedule and Finished verification.

Without D1–D3 on the current boot, the digest classrefs still resolve as MD5Digest/SHA1Digest while S207's code operands expect SHA256Digest, so handshake object initialization throws before `ClientHello` is serialized. This is a strong hypothesis, not yet live-verified.

Also note: S205's old decryptor patch used `P2+0x219` (wrong); S207 corrected it to `P2+0x1ef` for method `0x205f`.

---

## 3. Authoritative files and full paths

### Workspace / offline sources

- Workspace root: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`
- Patch plan: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/TLS342_PATCH_PLAN.md`
- Patch builder: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/build_tls12_342.py`
- Machine-readable patch report: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/patch_report.json`
- Unpatched 342 code image: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/net_rim_crypto-10_342_code.bin`
- Reference fully-patched data image (D1–D3 already applied): `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/net_rim_crypto-10_342_tls12_data.bin`
- Durable firmware payload (original data): `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/chevka_extract/chevka_payload.bin`
  - DATA_START = `0xe16ce6c`, DATA_SIZE = `0x8fac`
- Layout report: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/tls342_layout_report.json`
- SNI notes: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/TLS342_SNI_NOTES.md`

### Live-stage / diagnostic files

- Deployed S207 stage: `/tmp/opencode/stage207_body.js`
- Scanner stage base: `/tmp/opencode/stage206_body.js`
- Previous scanner stage: `/tmp/opencode/stage204_body.js`
- Earlier data-patch reference stage: `/tmp/opencode/stage195_body.js`
- Earlier data-patch reference stage: `/tmp/opencode/stage191_body.js`
- Digest reroute stage: `/tmp/opencode/stage203_body.js`
- Earlier working digest reroute stage: `/tmp/opencode/stage202_body.js`
- Disassembler: `/tmp/opencode/dis.py`
- Beacon log: `/tmp/opencode/web/beacons.log`
- HTTPS raw capture log: `/tmp/opencode/tls12/capture.log`
- OpenSSL 8445 log: `/tmp/opencode/tls12/server8445.log`
- Raw capture server: `/tmp/opencode/tls12/raw_tls12_capture.py`
- OpenSSL TLS 1.2 test server: `/tmp/opencode/tls12/tls12_server_8445.py`
- Capture analyzer: `/tmp/opencode/tls12/analyze3.py`

---

## 4. Offline work for Claude

### Task A — verify S207 failure root cause and prepare S208 data-page reseeding plan

Do this without touching live device files.

Current-boot data page bases are unknown; they must be re-scanned because reboot relocated them. Prior boot evidence gives the data mapping model:

- Runtime data linear address = `data_offset + 0x4f4`.
- For data offset `0x15ad`: linear `0x1aa1` = page 1 offset `0xaa1`.
  - Prior-boot runtime address `0x437bcaa1` -> physical page base `0x437bc000`.
- For data offset `0x6ab6`: linear `0x6faa` = page 6 offset `0xfaa`.
  - Prior-boot runtime address `0x43bf5faa` -> physical page base `0x43bf5000`.
- Classref[16] field is data offset `0x6abe` -> linear page 6 offset `0xfb2`.

Verify this mapping against `/tmp/opencode/stage195_body.js`, S195/S199 beacons, and the data images.

Suggested original-data scan markers (verify uniqueness, do not blindly trust):

- Data page 1, original data offset `0x15ad` is `CRYPTO_UNIT_TEST_APPLICATION_STACK\0`; possible marker at page offset `0x200`: `660c73680008a6a3` (or `0x300`: `07b965000c1b725d`)
- Data page 6 (`0x6ab6` region); possible marker at page offset `0x100`: `2a36670000070619`
- Choose markers with distinct first bytes so the S206 scanner dispatch cannot skip a candidate; also verify each 8-byte marker occurs exactly once in the original data image.

Deliver:

1. Exact scan patterns, page offsets, and expected page bases formula.
2. Exact runtime writes to reapply on the current boot:
   - page1 base + `0xaa1`: `53 48 41 32 35 36 44 b1 65 1b 00`
   - page6 base + `0xfaa`: `ad 15`
   - page6 base + `0xfb2`: `ad 15`
3. Correct L1 section descriptors to make writable/restore for the scanned page bases:
   - section = `page_base >>> 20`
   - descriptor index word = `(page_base >>> 20) * 4`
   - Must read/compute TTBR0 and use the existing `setSectionWritable`/`restoreSection` pattern from S195/S207, but dynamically for the scanned data pages rather than hardcoded prior-boot `0x437`/`0x43b`.
4. A recommended S208 stage design that:
   - scans/finds data page bases,
   - optionally includes idempotent code patches if a fresh boot is needed later,
   - applies D1–D3 **before** post-patch HTTPS test,
   - triggers both `8444` raw capture and `8445` OpenSSL TLS 1.2 server,
   - logs data page bases and readback of patched bytes.
5. A note on whether applying D1–D3 at runtime requires any module/class reload or whether the prior boot proves lazy classref resolution is sufficient.

### Task B — independently audit S207 explicit-IV patches and vtable assumptions

Check against `tls342/net_rim_crypto-10_342_code.bin`, `tls342_layout_report.json`, and `dis.py`:

- `SSLRecordProtocol.generateEncryptor` payload at code `0x63a7`.
- `SSLBlockDecryptor.read(byte[],int,int)` payload at code `0x205f`.
- Assumed vtable slots:
  - `SSLConnectionState.getIV = 30`
  - `getEncryptorEngine = 31`
  - `AESCBCEncryptorEngine.setIV = 4`
  - `InitializationVector.getData = 4`
  - `OutputStream.write(byte[],int,int) = 5`
- Validate `invokestatic_lib [26,82,52,166]` is `System.arraycopy`.
- Check logic of explicit-IV framing:
  - send: encryptor uses key-block IV, prepends 16-byte IV to ciphertext;
  - receive: reads/consumes 16-byte IV, decrypts explicit-IV record, strips first plaintext block;
  - expected Finished record payload length = 64 (16 IV + 48 ciphertext/MAC).
- Flag whether the current decryptor payload has an off-by-16 / block-strip / stream-read issue before S208 runs.

### Task C — offline harness

Use `/tmp/opencode/tls12/analyze3.py`, `raw_tls12_capture.py`, `tls12_server_8445.py`, and `server.pem` to:

- validate expected raw record shapes for TLS 1.2 explicit-IV AES-128-CBC-SHA;
- confirm what a successful post-S208 exchange should look like on `8444` and `8445`;
- produce concise pass/fail criteria to check in `capture.log` and `server8445.log`.

### Task D — next HTTPS blockers (design only)

After TLS 1.2 wire framing works:

1. **SNI**: find minimal bytecode/data patch to add `server_name` extension to ClientHello using `getDomainName`. Start with `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/tls342/TLS342_SNI_NOTES.md`.
2. **Trust prompt / certificate validation**: locate where HTTPS stack prompts “site not secure” and how to accept/allow test cert or handle trust without breaking stock apps.
3. **Cipher suite / MAC digest coverage**: check whether module-wide MD5/SHA1 -> SHA256 reroute breaks HMAC-SHA1 suites; verify chosen suite (`TLS_RSA_WITH_AES_128_CBC_SHA` `0x002F` vs SHA256 `0x003C`) and downstream behavior.
4. **App-level HTTPS**: identify remaining stock app behaviors after TLS handshake succeeds.

---

## 5. Ownership / do-not-touch list

Claude should **not** modify or race these live files:

- `/tmp/opencode/web/reentry.html`
- `/tmp/opencode/web/state.json`
- `/tmp/opencode/web/beacons.log`
- `/tmp/opencode/web/served.log`
- `/tmp/opencode/tls12/capture.log`
- `/tmp/opencode/tls12/raw.log`
- `/tmp/opencode/tls12/server8445.log`
- live stage file `/tmp/opencode/stage208_body.js` (main agent will own deployment numbering)

If producing offline notes, write them under:

`/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/astra_out_js/CLAUDE_S208_FINDINGS.md`

or return findings directly to the user for main-agent integration.

---

## 6. One-line state summary for Claude

S207 applied all TLS 1.2 code patches on the new boot, including explicit-IV replacements, but omitted the reboot-erased data patches D1–D3; HTTPS triggers now connect and immediately EOF before ClientHello. Next action is to scan for the relocated module data pages (data mapping prefix `+0x4f4`), reapply the `SHA256Digest` identifier/classref data patches, then retest explicit-IV TLS 1.2 against `8444` and `8445`.
