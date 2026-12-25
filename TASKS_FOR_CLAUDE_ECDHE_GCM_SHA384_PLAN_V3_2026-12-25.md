# Claude follow-up V3 — 342 verification + exact ECDHE/GCM implementation patch spec (2026-12-25 05:20 UTC)

Read-only/offline. Do not touch device/staging/logs; do not edit AGENT_SYNC. Write
`astra_out_js/CLAUDE_ECDHE_GCM_SHA384_PLAN_V3.md`.

V2 is a strong step forward (NativeBlockCipher raw AES blocks, bytecode CTR+GHASH ~480B,
WTLS code space). Before MAIN starts patching, resolve these correctness/version issues and
provide an exact 342-targeted patch table.

## 1. Version mismatch: 1098 decompiled vs 342 device — MUST verify first

Your class IDs/ordinals/method line numbers come from
`/tmp/opencode/analysis_backup/coddec/decompiled/.../crypto_sibs` and
`/tmp/opencode/deccldc/decompiled` — these headers say **Module version 7.1.0.1098**.
The phone firmware modules are **7.1.0.342** extracted from `chevka_extract/chevka_payload.bin`
(`tls342/net_rim_crypto-10_342_code.bin` code 0xd108 vs 1098 `net_rim_crypto-10.cod` code 0xcf04,
different classref counts 166 vs 136). See COORD.md note: "CODs were 7.1.0.1098 but firmware was
mostly 7.1.0.342 (chevka)".

Therefore verify/re-derive against 342 device modules:
- `net_rim_crypto-10` 342 (known images in `tls342/`): exact logical offsets for all suite
  tables/methods you listed; compare your offsets (P7+... etc.) against 342 `dis342` layout,
  not 1098.
- `net_rim_cldc-6` 342: confirm `NativeBlockCipher` exists, its **342 class ID/method ordinals**
  and method bytecode signature (`initializeAES`, `crypt`, `cryptBulkData`, `cryptCBC`). Extract
  the 342 version from `chevka_payload.bin` (or find existing 342 extraction) — do not assume
  1098 IDs.
- `net_rim_crypto-2` 342 & `net_rim_crypto` 342: confirm `ECDHKeyAgreement`, `ECKeyPair`,
  `ECPublicKey`/`ECPrivateKey`, `ECCryptosystem` class/method ordinals for 342.
- `net_rim_crypto-3` 342: SHA384 classes if needed later.
- WTLS code space: verify WTLS classes actually exist in 342 `net_rim_crypto-10` (and/or which
  module), exact class/method offsets and byte lengths you propose to overwrite.
- If 342 modules are not already available as extracted CODs, write an extraction helper under
  `/tmp/opencode/ecgcm/` to pull them from `chevka_payload.bin` (use the existing
  `tls342/extract_342_tls.py` layout/tools as reference) and cite checksums/sizes.

## 2. Accessibility / patch mechanics

- `NativeBlockCipher` is package-private (`abstract final class`, package
  `net.rim.device.api.crypto`) in `net_rim_cldc-6`. TLS code is in
  `net.rim.device.api.crypto.tls.ssl30` (different package/module). Explain the exact call path:
  can we overwrite an existing public method in a class in package `net.rim.device.api.crypto`
  (e.g., in `net_rim_crypto-1` or `net_rim_cldc-6`) as our AES block/CTR helper and call it?
  Show class/method refs and module refs needed in `net_rim_crypto-10` classref table, and how
  to add/replace classrefs/memberrefs in the module data section at runtime (classref table
  expansion vs overwriting unused WTLS classrefs — give exact existing unused slots and new
  entries).
- Confirm `initializeAES(byte[] key, int ?, boolean)` parameter semantics (128 = bits or 16 =
  bytes?) by reading its callers (e.g., AESCBCEncryptorEngine) in 342; confirm `crypt()` block
  size/offset behavior and object allocation (can we cache the NativeBlockCipher instance in a
  static/field? UTF/constant pool refs?).
- How to add/route new bytecode without creating a brand new class (or if you rely on
  overwriting WTLS methods, give exact method slot offsets/lengths; note CLDC method table
  entries include bytecode offsets/lengths – changes must fit existing slots or fixed
  method-table edits must be described precisely).
- `TLSCipherSuites.KEY_EXCHANGE_MAP.put()` etc.: exact bytecode/data offsets for 342 and
  whether Map.put can be called or static tables patched directly; if calling Map.put, confirm
  map is invoked in static init only or at runtime and how to trigger; otherwise patch static
  array/table bytes directly (give exact addresses/offsets and bytes).
- Any new fields needed on `SSLConnectionState`/`SSLHandshakeProtocol` (e.g., server EC point,
  ephemeral client keypair, shared secret, GCM key state). Adding fields to existing classes is
  hard; propose reusing existing fields (e.g., overwrite `_publicKey`/`_keyPair`/extra digest
  fields/byte[] slots) with exact 342 field offsets and types. Give concrete field reuse plan.
- Certificate ECDSA path: can we skip extracting/validating cert pubkey for ECDHE if SKE
  signature verify is bypassed? What does stock Certificate parser do for ECDSA certs in 342;
  which method/offset might reject non-RSA keys? Give exact bypass/fix if needed.
- Premaster length: replace hardcoded 48 usages with `arraylength` (do NOT pad ECDH Z; padding
  would change the premaster and break key agreement). List exact 342 offsets/bytecode sites
  for premaster/master/PRF/key-expansion/Finished/session-cache length assumptions.

## 3. Correct GCM design details (bytecode AND 342 offsets)

- Fix/verify GHASH algorithm: V2 sample loop tests bits of H while shifting V=X; provide a
  correct standard GHASH (NIST SP 800-38D) with exact byte/bit order (big-endian words), and
  include test vectors (NIST/OpenSSL) for zero key/block and a known TLS1.2 GCM record.
- Confirm AES-GCM nonce/J0/counter: TLS1.2 nonce = 4-byte implicit salt + 8-byte explicit nonce;
  J0 = nonce||0x00000001; encryption counter starts at 2; tag = GHASH(AAD || C || lenblock) xor
  AES(K,J0); AAD = seq_num(8)||type(1)||version(2)||plaintext_len(2). Include tag length 16,
  TLS record length = 8 + ct_len + 16; sequence number handling (incl. first encrypted
  Finished record after CCS and increment per record) and both encrypt & decrypt paths (V2
  only sketched decrypt; TLS handshake also needs encrypt Finished/application data and
  alerts). Verify exact behavior against host servers 8460-8463 captures.
- Exact integration into 342 `net_rim_crypto-10`:
  * list every suite metadata patch for `0xC02F`/`0xC02B` (and `0xC030`/`0xC02C` if SHA384
    included later) across all switch tables/factories (`SSLCipherSuiteFactory.getConnectionState`,
    `TLSCipherSuites` arrays, `KEY_EXCHANGE_MAP`, priority/getPriority, cipher properties:
    cipher type/AEAD flags, block size, key lengths 16/32, fixed IV 4, record IV 8, MAC
    algorithm none/SHA256, hash size 32, PRF hash, certificate type).
  * key expansion lengths: GCM key block = client_write_key(16 or 32) + server_write_key(16 or
    32) + client_write_IV(4) + server_write_IV(4) (no MAC keys); exact changes in key
    schedule code/offsets.
  * existing record encrypt/decrypt classes/methods in 342 (the ones previously patched for
    explicit-IV CBC at P6+0x537/P2+0x1ef plus their callers): exact dispatch point for
    switching to GCM per connection state/suite; how to call our bytecode GCM helper; how to
    allocate/hold AES cipher state per connection.
  * alerts/tag failure behavior; record length/fragmentation limits.
- 342 code-cave/method overwrite budget: exact WTLS method address ranges and sizes in 342
  `net_rim_crypto-10` (or other module), including how much room for CTR+GHASH+glue; what to
  overwrite (class/method ordinals and code offsets); fallback if you need > available one
  slot (split across methods/classes?).
- SHA-384: only needed for AES-256-GCM-SHA384 suites; note if deferred.

## 4. Deliverable

`astra_out_js/CLAUDE_ECDHE_GCM_SHA384_PLAN_V3.md`:
- A "342 verification results" table (what matched 1098 vs corrected 342 values).
- Exact patch tables for M1 (ECDHE-CBC) and M2 (AES128-GCM-SHA256) at byte/logical-offset
  level (module, offset, original->new bytes or bytecode pseudo/asm, classref/methodref edits,
  field/reuse plan), sufficient for MAIN to implement stage JS without further reverse
  engineering.
- Corrected GHASH/CTR/GCM pseudocode + test vectors; local server test plan (8460-8465 are
  running).
- Honest blockers remaining (if any) and whether recommended path is M1 then M2.
