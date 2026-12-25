# Claude parallel task — 342 ground truth + GCM RSA-GCM (0x009C) independent path (2026-12-25 13:30 UTC)

Read-only/offline. Main is implementing **M1 (ECDHE-RSA/ECDSA + AES128-CBC-SHA256, 0xC027/0xC023)**
in the staging JS stages. You work in parallel on the items below; write reports/code artifacts under
`astra_out_js/` and scratch under `/tmp/opencode/ecgcm/`; do NOT edit `/tmp/opencode/web` or
`staging_web` templates (Main owns those). Do not touch phone/staging logs; do not edit AGENT_SYNC.

## A. MUST FIRST: actual 342 extraction / verified ordinals (don't rely on 1098)

V4/handoff assume class IDs from 7.1.0.1098 apply to 342. Counterexample: TLSCipherSuites was
#21 in 1098, #27 in 342. Public API modules (`net_rim_crypto*`) likely also need verification:
- Extract the real **342** modules from
  `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/chevka_extract/chevka_payload.bin`
  (crypto-1, crypto-2, crypto, crypto-3, cldc-6 / any needed) into `/tmp/opencode/ecgcm/342mods/`
  with a script + sha256; use `tls342/extract_342_tls.py` / `cod_editor.py` / disassembler helpers
  and existing COD payload structure notes. If payload holds all modules via a directory, document
  how you located them.
- Verify/fix every ordinal used by the plan **against 342**, not 1098:
  `ECCryptoSystem`, `ECKeyPair`, `ECPrivateKey`, `ECPublicKey`, `ECDHKeyAgreement`,
  `AESKey`, `AESEncryptorEngine`, and any `DataBuffer` methods.
- Verify the runtime **classref/methodref mechanics** inside `net_rim_crypto-10` 342:
  * Where are existing classrefs to EC/AES/DataBuffer/public crypto classes already present?
    Can new refs reuse unused WTLS classref slots or are there spare/entries? Exact classref
    entry indexes/data offsets and class/method resolution format for 342.
  * `cod_editor.py` is an offline COD editor; runtime staging patches write module code/data
    bytes in RAM. Explain how the patch stage should edit classref/memberref tables at runtime
    (bytes/offsets, module IDs for cross-module refs) without requiring module reload.
  * Verify access checks: can TLS classes call public `AESEncryptorEngine.encrypt`, `AESKey`
    ctor, `ECCryptoSystem.getInstance`, `ECKeyPair`, `ECPublicKey` ctor,
    `ECDHKeyAgreement.generateSharedSecret`? Give exact method descriptors/ordinals in 342.
- Provide exact **WTLS method slots** to overwrite for new bytecode: class/ordinal, method
  ordinal, code logical offset, original byte length; confirm WTLS classes are unused enough
  (WAP 1.x only) and how a patched TLS method branches to them (branch distance fine? method
  call via classref/methodref).
- Confirm M1 ECDSA cert path: what stock 342 Certificate parsing does for ECDSA certs, what
  happens if SKE signature verify is skipped, and exact 342 offsets for
  `SSLHandshakeProtocol.serverKeyExchange`, `TLSHandshakeProtocol.clientKeyExchange`,
  `generatePremasterSecret` 0x477d, premaster/PRF/length uses, suite metadata tables
  (`TLSCipherSuites`, `TLSCipherSuiteFactory.getConnectionState`, `getKeyExchangeAlgorithm`,
  `getPriority`, `KEY_EXCHANGE_MAP` data offset).
- Output exact 342 patch table for M1: module, logical offset, original bytes, replacement
  bytes/bytecode (or exact op sequence + branch fixups + classref indices), WTLS trampoline
  bytes, data edits. Main will translate to stage JS.

## B. Parallel M2 (GCM) — decouple from ECDHE using RSA-GCM 0x009C

To let M1 and GCM proceed in parallel, design/validate GCM independently on
`TLS_RSA_WITH_AES_128_GCM_SHA256` (`0x009C`) which reuses the existing RSA key exchange and
RSA cert path (no ECDHE needed). A local test server is now running on host:
`:8466` — TLS1.2 only, `AES128-GCM-SHA256` (0x009C), RSA cert, verified with openssl.

Deliver:
1. GCM core helper bytecode design (CLDC) callable from TLS record code using verified 342
   public `AESEncryptorEngine.encrypt` (class #? 342) with `AESKey` from raw bytes:
   - CTR keystream (AES-encrypt counter blocks; J0=nonce||1; counter starts 2; partial blocks)
   - GHASH (validated with nonzero NIST SP800-38D/OpenSSL vectors; `ghash_test.py` exists)
   - per-record decrypt/verify and encrypt/tag; AAD = seq(8)||type||version(2)||plaintext_len(2);
     tag 16; record data = explicit nonce(8)||ciphertext||tag; seq number increment; tag-fail alert.
   - Exact allocation/field/state reuse: per-connection AESEncryptorEngine+AESKey+client/server
     fixed IVs(4), sequence numbers, GCM state; where to store without new fields; key block
     layout for AEAD (no MAC keys; client/server keys 16B + fixed IV 4B each) and changes to
     existing key-expansion/getConnectionState for 0x009C (and later 0xC02F/0xC02B).
   - WTLS code space allocation plan (specific slots/methods and byte lengths), entry/return
     conventions for helper calls from patched existing TLS methods, stack/local/exception plan.
   - Suite metadata patches for 0x009C first: `TLSCipherSuites`, factories, getConnectionState,
     KEX map (RSA=1), priority, cipher properties (AES128-GCM, tag 16, explicit IV 8, fixed IV 4,
     hash SHA256, PRF SHA256), record dispatch (how existing CBC encrypt/decrypt methods choose
     GCM for this suite; exact 342 offsets/bytes).
2. Patch table for 0x009C (RSA-GCM) at exact 342 offsets/bytes (like M1) so Main can build a
   `stage_gcm` test in parallel: local 8466 handshake + Finished + HTTP request; then take the
   same GCM helper and add 0xC02F/0xC02B once M1 ECDHE lands (integration patch notes).
3. Verify on paper with actual TLS1.2 GCM record test vectors (generate with openssl/Python) that
   nonce/AAD/tag/CTR match OpenSSL exactly; include expected hex for one full record.

## C. Dual-firmware support: 342 AND 1098 (user requirement)

User wants the patch set usable on both OS builds: 7.1.0.342 (debug/recovery device) and
7.1.0.1098 (more stable daily phone). Do NOT assume one offset/ordinal table fits both.

Deliver a **version profile** design and the 1098 side of it:
1. Extract real **1098** modules too (from
   `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/9900_loaderfiles_extracted/`
   `data1_extracted/net_rim_crypto.cod` jar / `cldc_full_patched` or other 1098 images) into
   `/tmp/opencode/ecgcm/1098mods/`; note cldc is 1098 in those dirs. Verify what modules/classes
   exist in 1098 vs 342, especially `net_rim_crypto-10` class numbering/offsets, `crypto-1/2`,
   `net_rim_cldc-6` `NativeBlockCipher`/`AESEncryptorEngine` ordinals, and WTLS cave ranges.
2. Produce per-version profile tables (342 and 1098) for the *existing landed patch set* too:
   scan fingerprints/tokens, baseline P8/P5/D1/D6 offsets & data patches, encdec ENC/DEC target
   method offsets (P6/P2), snitrust CH offsets + VSC, cipher 0x003C suite table offsets
   (P7/SD/D1 + class numbers), premaster/etc. new M1/M2 sites. Key every offset by version.
3. Detect version at runtime in `stage_scan` (e.g., module fingerprint/classref count/code-size
   signature) and emit `VER=342|1098`; server renders stages with the matching profile. Every
   patch site must have pre/post byte checks so a wrong profile aborts safely (never writes).
4. Separate version-independent payloads (new GCM helper bytecode/constants/cipher suite IDs)
   from version-specific site maps (offsets/classref indices).
5. Note current live `staging_web` is 342-only; explicitly flag that running `/reentry` on 1098
   before the 1098 profile is verified aborts/unsafe.

Add this as section C in `astra_out_js/CLAUDE_ECDHE_GCM_PARALLEL_REPORT.md` (or a separate
`CLAUDE_342_1098_PROFILES.md`): comparison table 342 vs 1098 for every offset/ordinal needed,
what matches, what differs, and exact extraction/profile instructions.

## Deliverable

`astra_out_js/CLAUDE_ECDHE_GCM_PARALLEL_REPORT.md`:
- 342 extraction files + sha256 + extraction script path;
- verified 342 ordinals/offsets/classref mechanics table;
- M1 exact 342 patch table (fill all previously TBD/TBD items);
- M2 0x009C GCM design + exact 342 patch table + test vectors; integration notes for
  0xC02F/0xC02B;
- any remaining go/no-go issues.
