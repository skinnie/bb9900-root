# Claude blocker task A — Extract 342 ECDH class ordinals (2026-12-25)

Read-only/offline. Do not touch device/staging/logs; do not edit AGENT_SYNC.
Write `astra_out_js/CLAUDE_BLOCKER_A_ECDH_ORDINALS.md`.

## Context

ECDHE implementation for BB9900 TLS needs ECDH classes from `net_rim_crypto-2`. The decompiled
1098 modules show:
- `ECDHKeyAgreement` = net_rim_crypto-2.cod Class #42
- `ECKeyPair` = net_rim_crypto.cod Class #33
- `ECPublicKey` = net_rim_crypto.class#35
- `ECPrivateKey` = net_rim_crypto.class#34
- `ECCryptoSystem` = ? (need to find)

But the device runs **7.1.0.342** firmware (chevka autoloader), not 1098. Class ordinals may differ.

## Task

1. **Extract 342 net_rim_crypto-2** from `chevka_extract/chevka_payload.bin`:
   - Use `tls342/extract_342_tls.py` as reference for extraction pattern
   - Find net_rim_crypto-2 offset in chevka_payload (search for module header/strings)
   - Extract code and data sections
   - Save to `/tmp/opencode/ecgcm/net_rim_crypto-2_342_code.bin` and `_data.bin`

2. **Parse 342 crypto-2 class table**:
   - Use `dis342.py` pattern to decode classdefs
   - Find class ordinals for: ECDHKeyAgreement, ECKeyPair, ECPublicKey, ECPrivateKey, ECCryptoSystem
   - Find method ordinals for:
     - `ECDHKeyAgreement.generateSharedSecret(ECPrivateKey, ECPublicKey, boolean)`
     - `ECKeyPair.<init>(ECCryptoSystem)`
     - `ECKeyPair.getECPublicKey()`
     - `ECKeyPair.getECPrivateKey()`
     - `ECPublicKey.getEncoded()` (if exists)

3. **Also check net_rim_crypto (base module)** for ECKeyPair/ECPublicKey if they're there instead.

4. **Compare with 1098** and document any differences.

## Deliverable

`astra_out_js/CLAUDE_BLOCKER_A_ECDH_ORDINALS.md`:
- Extraction commands/offsets used
- 342 class ordinal table vs 1098
- 342 method ordinal table with code offsets
- Any differences that affect the patch plan
