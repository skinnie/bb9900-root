# BB 9900 TLS 1.2 — implementation roadmap

Goal: stock browser / music / email talk HTTPS to modern servers (incl. Tailscale Funnel → NAS).

Target: in-place rewrite of TLS behaviour inside `firmware/Java/net_rim_crypto.cod` so stock
apps calling `net.rim.device.cldc.io.ssl.SSLConnection` end up speaking TLS 1.2.

Device is currently recovered (bjavaloader works). Rooted ([[bb9900-root-access]]).
Signing cracked ([[bb9900-cod-signing]], `bb9900_root.py`). Build pipeline proven
(`bbotp/build-bb.sh`). Coddec disassembler built and null-patched:
`java -cp /tmp/claude-1000/s/190104862997/scratchpad/coddec-build net.rim.tools.compiler.Compiler <cod>`.

## Infrastructure already in place

- 1433 stock .cod modules at `firmware/Java/`
- `LDRAppend.bin` (180,736 B, extracted from flash2.pcap, verified)
- `rapc.jar`, `net_rim_api.jar`, `preverify`, JDK 8 (at `dev-toolchain/jdk8u504-b01`)
- flash2.pcap + flash3.pcap for any re-flash reference
- OS 7.1 classes decompiled by `bbsim/decompile-os.sh` → `bbsim/os-jars/net_rim_cldc.jar` + `bbsim/x/Java/*.cod`
- Working TLS 1.2 client code (BouncyCastle-based) in `apps/tlstest/src/MiniTls.java` — reference for handshake logic

## Classes in net_rim_crypto.cod that need surgery

All in `net.rim.device.api.crypto.tls.*`:

| Class | What must change | Scope |
|---|---|---|
| `tls10.TLSRecordProtocol` | version bytes 0x0301 → 0x0303; add TLS 1.2 record format for AEAD (explicit nonce, auth tag, no padding/MAC pattern); `getLocalVersion()`, `getProtocol()`, record encrypt/decrypt entry points | large |
| `tls10.TLSP_hash` | PRF: TLS 1.0 P_MD5⊕P_SHA1 → TLS 1.2 HMAC-SHA256 (and SHA-384 for AES-256 suites) | medium (~50 bc lines) |
| `tls10.TLSHandshakeProtocol` | Finished message hash: MD5+SHA1 of handshake transcript → SHA-256; handshake message type dispatch unchanged; ClientHello `signature_algorithms` extension; CertificateVerify hash algorithm | medium-large |
| `tls10.TLSCipherSuites` | add AES-GCM suites (0xC02F ECDHE-RSA-AES128-GCM-SHA256, 0xC030 ECDHE-RSA-AES256-GCM-SHA384); add their `KEY_EXHANGE_MAP` entries; extend `_supportedCipherSuites*` arrays | medium |
| `tls10.TLSCipherSuiteFactory` | AEAD cipher construction path (new) — current code only wires block + stream ciphers | medium-large (new code) |
| `ssl30.SSLBlockDecryptor` sibling | create `SSLAEADDecryptor` (new class) — different record parsing: explicit nonce prefix (8 B), ciphertext, auth tag (16 B); AES-GCM per RFC 5288 §3 | large (new class) |

Plus a patch to **another** cod (ModId 6, probably `net_rim_cldc`):
- `net.rim.device.cldc.io.ssl.SSLConnectionOptions`: expose / default a max-protocol field allowing 0x0303, if hard-capped to TLS 1.0 today.

Primitives already present in `net_rim_crypto.cod` (verified via disasm 2026-12-07): SHA256Digest, SHA384Digest, ECDHKeyAgreement, AES (all modes), AESCTRDRBG, HMAC wrappers. No missing crypto.

## Session plan (concrete order)

**S1 — tooling & format (1 session)**
- Finish parsing `.cod` structure in Python: routine table → byte offset of each method.
- Script: locate method by (class, name, signature) → return `(offset_in_file, length, bytecode)`.
- POC: patch `TLSRecordProtocol.getLocalVersion()` to return 0x303, re-sign with `bb9900_root.py`, push via bjavaloader, confirm stock `javax.microedition.io.Connector` reports new version. One method. End-to-end.

**S2 — PRF + Finished (1 session)**
- Rewrite `TLSP_hash` to drive HMAC-SHA256 end-to-end (TLSCipherSuites can pick SHA-256 as the suite's HMAC output).
- Update `TLSHandshakeProtocol` Finished verify_data to use SHA-256 of handshake transcript.
- Unit-test on wire against OpenSSL `s_server -tls1_2`.

**S3 — Cipher suite table + CBC SHA-256 suite (1 session)**
- Add suite 0x003C `TLS_RSA_WITH_AES_128_CBC_SHA256` (CBC, no AEAD required yet — reuses existing SSLBlockDecryptor).
- Extend `KEY_EXHANGE_MAP` and `_supportedCipherSuites*` tables.
- Verify handshake goes through against OpenSSL with `-cipher AES128-SHA256 -tls1_2`.

**S4 — AEAD record layer (1-2 sessions)**
- New class `SSLAEADDecryptor` in the ssl30 package (sibling .cod loaded alongside).
- Wire from TLSCipherSuiteFactory for GCM suites.
- Add suites 0xC02F / 0xC030 (ECDHE-RSA-AES128/256-GCM-SHA256/384).
- Add `signature_algorithms` ClientHello extension so server uses sha256+rsa.

**S5 — Real server test + Tailscale Funnel (1 session)**
- Browser → https://google.com (modern), observe handshake with Wireshark on NAS.
- Browser → Tailscale Funnel public URL for NAS. Done.

## Known traps

- `.cod` sibling modules: `net_rim_cldc.cod` is a ZIP of ~38 sibling cods. Edits must not grow a class past its sibling's 64 KB cap.
- Signing invalidates on any byte change — `bb9900_root.py` has the cracked sign step; verify the key ID the running device accepts (per [[bb9900-root-access]]).
- `AllowUnsigned` IT policy covers sideload-apps; patching a SYSTEM module may still need a signed-replacement push. Confirm empirically in S1.
- Fixup tables in `.cod` reference absolute offsets; growing a method shifts every later routine → pad/trim to same length when possible, otherwise rebuild the routine table.
- Memory [[bb9900-port443-blocked]]: unsigned apps can't open port 443. System modules aren't unsigned, so this constraint shouldn't apply here, but worth watching.

## Current working state

- Disasm of `net_rim_crypto.cod`: `/tmp/claude-1000/s/190104862997/scratchpad/net_rim_crypto_disasm.txt` (290k lines).
- Coddec build: `/tmp/claude-1000/s/190104862997/scratchpad/coddec-build/` (null-patched, Compiler main).
- Prior patched copies: `cert_dump/modules/net_rim_crypto_patched*.cod` — cert-work only, NOT TLS 1.2.
- Baseline: `cert_dump/modules/net_rim_crypto_BACKUP.cod` (stock).

Related memory: [[bb9900-tls12-patch-plan]], [[bb9900-stock-tls-location]], [[bb9900-cod-signing]], [[bb9900-root-access]].

---

## Current live implementation state (2026-12-24)

The plan above was the early module/class map. The active implementation
route is now **in-memory bytecode/data patching of stock `net_rim_crypto-10`**
after the browser → kernel R/W → `/reentry` chain, not firmware reflashing.

- Working baseline: `TLSPRF`/digest operands changed to `SHA256Digest`,
  `Finished` seed length/offset 32, D1/D6 class/string data updated; verified
  against the TLS 1.2 test server (`analyze3`: `dig sha256`, `mac sha1`,
  `macok True`, `vdmatch True`, Finished `len=48` implicit IV).
- In progress: explicit-IV CBC framing in `SSLRecordProtocol.generateEncryptor`
  (logical `0x63a7`) and `SSLBlockDecryptor.read` (logical `0x205f`), with
  per-boot page scan + section RW + byte writes + `DCCIMVAC`/`ICIALLU`.
- Current blocker: `generateEncryptor` patch calls `engine.setIV(iv)` via
  `invokevirtual_short` on the interface-typed `BlockEncryptorEngine`
  return from `getEncryptorEngine()`; `setIV` is only on concrete
  `AESCBCEncryptorEngine`/`CBCEncryptorEngine`. Next step is the no-`setIV`
  variant (`state.getIV().getData()` prepended to wire + decryptor
  extra-block shift), then per-record IV reset.
- Full notes, boot #11 layout, bytecode hex, and external-repo relevance:
  see [FINDINGS_2026-12-24.md](FINDINGS_2026-12-24.md).
- Related external projects: `wumbomumbo/SocketTLS` is an app-level
  BouncyCastle TLS 1.2 library (fallback/reference only, not system-wide);
  `stanw47/Blackberry-9930-Research` is a same-platform RRT/boot-chain/
  browser research cross-check.

---

## Explicit-IV milestone (2026-12-24 17:20 UTC)

- True method extents: `generateEncryptor` code is 59 bytes (write of 68
  overwrote the next method header); `SSLBlockDecryptor.read` replacement fits
  in 51 bytes (87-byte writes overwrote tail + next header).
- Working 59-byte `ENC_v6` resets `engine.setIV(state.getIV())` per record and
  prepends the IV bytes; 51-byte `DEC` uses the extra-block CBC shift.
- S256–S258 verified `iv 16 explicit`, `macok True`, `vdmatch True`,
  `/8445` `TLS_OK` TLSv1.2 AES128-SHA and full HTTP GET across multiple
  records; S260 staged to verify CORS/XHR 200.
- Next: SNI ClientHello extension (stock emits none), random per-record IV,
  modern CA trust / cipher-suite coverage for public HTTPS servers.
