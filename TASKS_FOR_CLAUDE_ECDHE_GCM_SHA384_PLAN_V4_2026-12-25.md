# Claude follow-up V4 — exact 342 patch spec + use public AESEncryptorEngine (no ARM stub) (2026-12-25 06:20 UTC)

Read-only/offline. Write `astra_out_js/CLAUDE_ECDHE_GCM_SHA384_PLAN_V4.md`. Do not edit
AGENT_SYNC / live staging.

V3 progress is useful (342 TLSCipherSuites/WTLS offsets verified). Before MAIN writes patches,
resolve these blockers/corrections — V3 still cannot be coded as-is.

## 1. GCM: reject ARM stub (Option D) for TLS record processing

The ARM `/dev/null`-handler stub is entered only via the staged Browser exploit chain
(JS `D.zzz/C.zzz` type confusion → user-mode `code[]` shellcode → GPU driver arbitrary write →
`/dev/null` read syscall). `net_rim_crypto` TLS code running inside arbitrary Browser/app HTTPS
requests cannot invoke JS `D.zzz` or that trigger chain, so a per-record ARM stub is not callable
from the TLS stack. Do not rely on Option D for system-wide TLS.

**Better path already visible in the decompiled 1098 crypto-1 sources (verify 342 ordinals):**
- `net_rim_crypto-1` class #3 `net.rim.device.api.crypto.AESEncryptorEngine` is a **public** class
  with **public final `encrypt(byte[] in, int inOfs, byte[] out, int outOfs)`** (raw 16-byte
  AES block encrypt; verified in
  `analysis_backup/coddec/decompiled/.../crypto_sibs/net_rim_crypto-1/net/rim/device/api/crypto/AESEncryptorEngine.java`
  lines 12, 286). It wraps `AESCryptoToken` (crypto-2 #27) and the native block cipher chain.
- GCM only needs AES **encrypt** blocks (CTR keystream for both encrypt and decrypt, plus
  `H = AES_K(0^128)`), so this public method is sufficient: call it from TLS/WTLS bytecode via
  `invokevirtual` classrefs, or put a tiny helper method in crypto-1 / overwritten WTLS slot.
- Verify: public constructors `AESEncryptorEngine(AESKey[, int flag])` and `AESKey` construction
  from raw bytes (class/module/ordinals/signatures) in **342**; whether TLS code can add classrefs
  to crypto-1 AESEncryptorEngine/AESKey (existing classref slots/unused WTLS classrefs/module
  refs) and call them without access checks. Also confirm the `int` constructor arg semantics.
- Then GCM = CTR wrapper loop (~80 B) + GHASH (~200 B) + nonce/AAD/tag glue (~120 B) in WTLS
  method space. Re-evaluate Option B only if AESEncryptorEngine is not usable in 342.

## 2. Still-missing 342 ground truth (must extract, not assume 1098)

V3 left critical ordinals/offsets TBD. Extract the actual 342 modules from
`chevka_extract/chevka_payload.bin` (see `tls342/extract_342_tls.py` layout; build a scanner for
other `net_rim_crypto*` / `net_rim_cldc-6` modules or disassemble directly from payload) and
produce verified 342 values:
- `net_rim_crypto-2` 342: `ECDHKeyAgreement`, `ECKeyPair`, key classes, `AESCryptoToken`, etc.:
  class IDs, method ordinals, exact descriptors/signatures.
- `net_rim_crypto` 342: `ECCryptosystem`/curve class, `ECPublicKey`/`ECPrivateKey` construction
  from raw uncompressed point bytes (`04||X||Y`) and `getEncoded()` semantics; `AESKey` class.
- `net_rim_crypto-1` 342: `AESEncryptorEngine` class ID, constructors, `encrypt` method ordinal.
- `net_rim_crypto-10` 342: exact SSLHandshakeProtocol/TLSHandshakeProtocol methods and bytecode
  offsets for:
  * ClientHello suite list & extension builder: exact existing bytes/writers (SNI v5 at CH
    logical 0x315b / sigalgs writer 0x31b6 in `stage_snitrust.js`), where to insert suites
    `C0 27`/`C0 23` (+4 bytes) and extensions supported_groups (10B) + ec_point_formats (6B) +
    ECDSA sigalg 0403 (+2B) = **+18B**; total record/handshake length growth is **+22 bytes**
    (suites +4 + ext +18) — verify exact length fields and offsets, not just "+18".
  * ServerHello/suite recognition tables (`TLSCipherSuites`, `TLSCipherSuiteFactory`,
    `getConnectionState`, `getKeyExchangeAlgorithm`, `getPriority`, KEY_EXCHANGE_MAP at exact
    342 data offset — V3 still TBD 0x3fc4).
  * `serverKeyExchange` tableswitch location/branch patch strategy in 342; exact data buffer
    method names/signatures (`readUnsignedByte`/`readShort`/`readFully` etc.).
  * `clientKeyExchange` builder 342 offsets/structure.
  * all hardcoded premaster-length-48 sites in 342 (`bipush 48` in master secret/PRF/key
    expansion/Finished/session cache) with exact offsets; **never pad ECDH Z to 48** (it changes
    premaster and breaks keys) — dynamic `arraylength` or proper length pass.
- Field planning: `_premasterSecret` is 48 bytes — **cannot hold the 65-byte server EC point**
  (V3 suggestion invalid). Give verified 342 SSLHandshakeProtocol/SSLConnectionState fields and
  a real plan to persist: server ephemeral point (65B), client ephemeral keypair, ECDH shared
  secret (32B), and per-connection GCM key state; new fields are hard in CLDC — find existing
  byte[]/Object fields that can be safely reused or side storage reachable from the handshake.
- Certificate handling for ECDSA certs (e.g. github.com/wikipedia/pscrb ECDSA leaf): trace what
  342 Certificate parser does with non-RSA SubjectPublicKeyInfo; if it rejects/needs fix, give
  exact method/offset patch. Confirm whether skipping SKE signature verification is possible
  under trust bypass and what stock code expects after SKE parse.

## 3. GHASH / GCM correctness

- Corrected GHASH loop in V3 looks structurally right; replace the all-zero test vector with
  non-zero NIST SP 800-38D / OpenSSL test vectors (H = AES_K(0), block, expected product and a
  real TLS1.2 GCM record vector). Include a small Python/Java reference test script for MAIN.
- Confirm NIST/GCM algorithm: J0=nonce||0x00000001; encryption counter starts at 2; tag = GHASH
  result XOR AES_K(J0); AAD = seq(8)||type(1)||ver(2)||plaintext_len(2); taglen 16; record data
  = 8B explicit nonce || ciphertext || tag; length block = len(AAD)*8 || len(C)*8; zero-padded
  partial blocks. Need both encrypt and decrypt paths + sequence number increment + first
  encrypted Finished record + alert/tag-fail handling.
- Key schedule for GCM: no MAC keys, key_block = client_write_key + server_write_key
  + client_write_IV(4) + server_write_IV(4) (for 0xC02F/0xC02B); exact 342 patch sites in key
  expansion/getConnectionState properties for AEAD; suite metadata entry values for 0xC02F/0xC02B
  (AES128-GCM, tag 16, explicit IV 8, fixed IV 4, no MAC). SHA-384 only for 0xC030/0xC02C
  (defer).

## 4. Deliverable

`astra_out_js/CLAUDE_ECDHE_GCM_SHA384_PLAN_V4.md`:
- New extracted 342 module files under `/tmp/opencode/ecgcm/` + sha256, with class/method
  ordinals & logical offsets verified (fill every TBD above).
- Concrete patch tables (module, logical offset, original/new bytes or bytecode op list including
  stack/branch fixups, classref/methodref edits, data edits, field reuse) for M1
  (`0xC027`/`0xC023` ECDHE-CBC) and corrected M2 (`0xC02F`/`0xC02B` GCM via public
  AESEncryptorEngine + WTLS code space) sufficient to write stage JS without further RE.
- Clear go/no-go list for any remaining unknown.
