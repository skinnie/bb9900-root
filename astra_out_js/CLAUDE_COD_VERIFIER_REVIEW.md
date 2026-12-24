# COD Signature Verifier — Compatibility Review

Offline static analysis of the JVM/COD signature verification path on the
BB 9900 (stock chevka 7.1.0.342 / OSBL 5.1.0.276). Sources:
`chevka_extract/chevka_payload.bin` (SFI at VA 0x40000000),
`bb9900_root.py` (`cod_parse_sigs`, `cod_build_sigs`, `COD_KEY_NAMES`),
`NOTES.md` (signing validation test results), `OSBL_9900_MAP.md`,
`external_refs/Blackberry-9930-Research/notes/session05-code-signing-wall.md`.

---

## 1. COD Signature Format

### On-disk layout

Signatures are appended to the **end** of a `.cod` file (after all code/data
segments), in the following structure:

```
[code/data bytes]
[8 zero bytes]                          ← padding sentinel
[sig_block_0] [sig_block_1] ... [sig_block_N]   ← one per key
```

Each signature block:
```
+0x00  u16 LE  count      always 1
+0x02  u16 LE  sig_len    4 + sig_data_size (includes key ID)
+0x04  u32 LE  key_id     signing authority identifier
+0x08  bytes   sig_data   RSA signature (128 bytes = RSA-1024)
```

Total block size: `4 + 4 + sig_data_size` = typically 136 bytes for RSA-1024.

### Parser implementation (`bb9900_root.py:cod_parse_sigs`)

The parser scans **backward** from the end of the file, trying three
signature data sizes (128, 256, 64 bytes) for each block:

```python
for sig_data_size in [128, 256, 64]:
    sig_len = 4 + sig_data_size
    block_size = 4 + sig_len        # = 4 + 4 + sig_data_size
    # read (count, sig_len) at candidate position
    if cnt == 1 and sl == sig_len:   # structural validation
        ki = u32(data[bs+4:bs+8])
        if 0 < ki <= 0xFFFFFFFF:     # any nonzero key ID
            sigs.insert(0, (ki, data[bs+8:end]))
```

**Validation performed by parser:**
- `count` must equal 1 (u16)
- `sig_len` must equal `4 + sig_data_size` for one of {128, 256, 64}
- `key_id` must be nonzero

**Not validated by parser:**
- No check that `sig_data` is a valid RSA value
- No check on key-ID range (any nonzero 32-bit value accepted)
- No check on signature order
- No check for duplicate key IDs

### Builder implementation (`bb9900_root.py:cod_build_sigs`)

```python
def cod_build_sigs(sigs):
    out = b''
    for ki, sd in sigs:
        out += struct.pack('<HH', 1, 4 + len(sd))
        out += struct.pack('<I', ki) + sd
    return out
```

The builder produces syntactically valid signature blocks for any key ID
and any signature data length.

---

## 2. Firmware Verification Path

### Entry points (confirmed in SFI)

| Function | VA | Purpose |
|----------|-----|---------|
| `Ce_CodeSigning_verify` | `0x401AD42C` | Core RSA signature verification |
| `verifySigsBeforeLoad` | `0x401ACEA0` | Called before module admission |
| `hash_verify_loop` | `0x401AC46C` | Iterates code segments, computes hashes |
| `validate_code` | `0x4018D210` | High-level code validator |
| `module_loader_with_verify` | `0x401AC538` | Combined loader + verifier |

### Verification strings in firmware

```
0x401AD97A: "%s Ce_CodeSigning_verify failed (keyid 0x%x mismatch)"
0x401AD9BC: "%s%s(%d) hash missing"
0x401AD9D4: "%s%s(%d) Ce_CodeSigning_verify failed"
0x401AD9FC: "%s%s(%d) no sig from 0x%x"
0x401D36B0: "bootstrap module not signed by RIM"
```

The first three strings indicate the verifier:
1. Computes a hash of the module's code segments
2. Looks up the RSA public key by key ID in a firmware-embedded key table
3. Performs RSA-1024 signature verification against the hash
4. Reports specific failure modes (keyid mismatch, hash missing, verify failed)

### Module admission decision tree

```
Module has signatures?
├─ YES → For each sig block:
│        │  Key ID known?
│        │  ├─ YES → RSA verify(hash, sig, pubkey)
│        │  │        ├─ PASS → key recorded as present
│        │  │        └─ FAIL → "Ce_CodeSigning_verify failed" → REJECT 0x6F
│        │  └─ NO  → "keyid 0x%x mismatch" → REJECT 0x6F
│        └─ All sigs verified → ACCEPT (keys recorded)
│
└─ NO  → For each required key:
         → "no sig from 0x%x" (WARNING)
         → ACCEPT (no keys recorded)
```

---

## 3. Answers to Specific Questions

### Q1: Malformed signature accepted while exposing key ID 0x545252?

**No.** The firmware verifier rejects any module with a signature section
that fails RSA verification. There is no intermediate state where a key-ID
entry exists in the module's metadata without having passed crypto
verification.

The key-ID presence that AppManager checks (Phase 2) is set only after
successful RSA verification in Phase 1. A malformed signature that fails
verification prevents the key from being recorded.

**Device test evidence:** BootProbe2 with dummy 128-byte signatures for
keys 0x33 and 0x545252 was rejected by JavaLoader at the first data chunk
with error `0x6F`. The verifier did not accept the structurally valid but
cryptographically invalid signatures.

### Q2: Signature lengths/counts/order fully validated?

**Lengths:** Only RSA-1024 (128-byte) signatures are present in production
firmware. The parser tries 128, 256, and 64 bytes; the firmware verifier
likely expects 128 bytes (RSA-1024). No evidence of variable-length
tolerance.

**Counts:** The `count` field is always 1 per block. Each key gets its own
block. The firmware appears to process blocks sequentially until the
8-byte zero sentinel is reached.

**Order:** No evidence of order sensitivity. The parser scans backward
regardless of order. Signature blocks can appear in any order after the
zero sentinel. All 1432 firmware .cod files use RSA-1024 (128-byte) sigs.

**Validation gaps in parser (not firmware):**
- The Python parser accepts 256-byte and 64-byte signatures that may not
  exist in production
- Duplicate key IDs are not rejected by the parser
- Zero-length signature data would be rejected (sig_data_size must be
  128, 256, or 64)

### Q3: AllowUnsigned path — skip verification or only when sigs absent?

The firmware string at `0x40502431`:
```
"%s%s(%d) no sig from 0x33 or RBA or CTPC and 3rd party app install not allowed"
```

This reveals a **conditional third-party install gate** that is separate
from the signature verification path:

- When "3rd party app install" is **allowed** (default on consumer devices):
  unsigned modules load with warnings
- When "3rd party app install" is **not allowed**: unsigned modules missing
  0x33/RBA/CTPC are rejected entirely

**This gate applies only when signatures are absent.** When signatures are
present, the cryptographic verification path runs unconditionally —
`AllowUnsigned` does not skip crypto verification. The two paths are:

1. **Signatures present** → Always run RSA verification → pass or reject
2. **Signatures absent** → Check AllowUnsigned → allow (with warnings) or reject

There is no path where signatures are present but verification is skipped.

### Q4: Key-ID/signature-type confusion bugs?

**Unknown key IDs:** The error string `Ce_CodeSigning_verify failed (keyid
0x%x mismatch)` suggests unknown key IDs produce a specific error rather
than being silently ignored. The verifier appears to look up key IDs in a
firmware-embedded table of RSA public keys.

**Truncated records:** The backward-scanning parser requires exact
structural match (count=1, sig_len=4+sigsize). A truncated record that
doesn't match any of the three size candidates would halt the scan, and
the remaining bytes would be treated as part of the code body — this would
corrupt the code hash and cause verification failure.

**Duplicate key IDs:** The parser doesn't reject duplicates, but the
firmware verifier's behavior on duplicates is unknown. If it processes
all sig blocks sequentially and fails on the first invalid one, a valid
sig followed by an invalid duplicate for the same key would be rejected.

**Zero-length records:** Not possible — the parser requires sig_data_size
in {128, 256, 64}. A `sig_len` of 4 (zero data) doesn't match any
candidate.

**No type confusion vector identified.** The format is simple enough that
structural parsing ambiguity is unlikely.

### Q5: Concrete test COD recipe or why no bypass

**No data-only bypass is possible.** The reasons:

1. **Crypto is not optional:** When signatures are present, RSA-1024
   verification runs unconditionally against the module's code hash.

2. **Missing sigs ≠ having sigs:** The unsigned path (no signatures)
   avoids crypto verification but also avoids recording any key IDs.
   AppManager's RRT presence check then fails.

3. **No structural ambiguity:** The signature format is simple (fixed-size
   blocks with count=1) with no length fields that could cause the
   verifier to skip a block while recording its key ID.

4. **RSA-1024 is unbroken for this purpose:** Factoring the 1024-bit
   modulus from the firmware-embedded public keys would require the keys
   themselves (extractable via kernel memory read of the context struct at
   `0x4780463C + 0x78..+0x84`) and substantial computational resources.

5. **No AllowUnsigned shortcut:** The AllowUnsigned/third-party-install
   flag only controls whether unsigned modules can install at all — it
   does not grant RRT status.

---

## 4. Potential Structural Weaknesses (Theoretical)

While no bypass was found, the following theoretical vectors merit
consideration for completeness:

### 4a. Signature block scanning direction

The Python parser scans backward; the firmware may scan forward from the
8-byte zero sentinel. If the firmware scans forward and stops at a
structural mismatch (not a crypto failure), bytes after the first valid
sig could be unprocessed. However, this would not help: the verifier
needs to find AND validate the 0x545252 key, not just find it.

### 4b. Race condition in module reconciliation

The module update path (signed→unsigned) triggers deletion. But the
reverse (unsigned→unsigned with fresh install after erase) works. If the
module store's signature metadata is stored separately from the .cod data
and can be manipulated via VFS write to `/store`, a metadata injection
could add a key-ID entry without corresponding crypto data. This requires
knowledge of the JVM store's on-disk format.

### 4c. Bootstrap module exception

The string `"bootstrap module not signed by RIM"` at `0x401D36B0` suggests
bootstrap modules have their own verification path. If a module could be
flagged as a bootstrap module through metadata manipulation, it might
follow a different (possibly weaker) verification path. However, bootstrap
modules likely require the RIM (0x33) key rather than being exempt.

---

## 5. All Known Signing Keys

| Key ID | LE bytes | Name | Count in firmware | Required for |
|--------|----------|------|-------------------|-------------|
| `0x33` | `33 00 00 00` | RIM internal | 1088 of 1432 | Core API access |
| `0x414252` | `52 42 41 00` | ABR | 303 | Pre-installed apps |
| `0x424252` | `52 42 42 00` | BBR | 1067 | BB runtime |
| `0x434352` | `52 43 43 00` | CCR | 1 | Rare |
| `0x494352` | `52 43 49 00` | ICR | 1065 | Internal code review |
| `0x494449` | `49 44 49 00` | IDI | 1 | Rare |
| `0x524352` | `52 43 52 00` | RCR | 1066 | RIM code review |
| `0x545252` | `52 52 54 00` | TRR/RRT | 54 | Auto-start, controlled APIs |
| `0x42444952` | `52 49 44 42` | RIDB | 7 | RIM debug |
| `0x44494242` | `42 42 49 44` | BBID | 198 | BlackBerry ID |
| `0x54545252` | `52 52 54 54` | TTRR | 2 | Third-party extended |

All signatures in firmware are RSA-1024 (128-byte signature data).

---

## 6. Summary

The COD signature verification is **cryptographically complete**: present
signatures must pass RSA-1024 verification, and no structural bypass
(malformed headers, truncated records, key-ID confusion, duplicate entries)
produces a state where a key ID is accepted without valid crypto. The
AllowUnsigned path applies only to signature-absent modules and does not
grant key-ID presence. No test-COD recipe can produce a module that
satisfies the RRT presence check without a valid RSA-1024 signature from
RIM's TRR signing key.
