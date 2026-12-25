# Claude blocker task B — ECPublicKey construction from raw bytes (2026-12-25)

Read-only/offline. Do not touch device/staging/logs; do not edit AGENT_SYNC.
Write `astra_out_js/CLAUDE_BLOCKER_B_ECPUBKEY_CONSTRUCT.md`.

## Context

For ECDHE ServerKeyExchange handling, we receive the server's ephemeral EC public key as raw
bytes: `04 || X (32 bytes) || Y (32 bytes)` for P-256.

We need to construct an `ECPublicKey` object from these bytes to pass to
`ECDHKeyAgreement.generateSharedSecret()`.

## Task

1. **Search decompiled 1098 crypto modules** for ECPublicKey construction:
   - `opencode_work/decbig/decompiled/net_rim_crypto/net/rim/device/api/crypto/ECPublicKey.java`
   - `opencode_work/dec1bit/decompiled/net_rim_crypto_1bit/...`
   - `opencode_work/deccldc/decompiled/net_rim_cldc/...`
   
2. **Find constructors/factory methods**:
   - `ECPublicKey(byte[] encoded)` - direct from bytes?
   - `ECPublicKey(ECCryptoSystem, byte[] x, byte[] y)` - from coordinates?
   - `ECPublicKey.getInstance(...)` - factory?
   - Any `fromEncoded()` or `decode()` methods?

3. **Check how existing code constructs ECPublicKey**:
   - Search for `new ECPublicKey` or `new_lib ECPublicKey` in decompiled code
   - Look at WTLS ECDH implementation (WTLSHandshakeProtocol) for examples
   - Check Certificate parsing for ECDSA certs

4. **If no direct constructor exists**, document alternative:
   - Can we construct ECPoint from X/Y and then ECPublicKey from ECPoint?
   - What classes are needed?

## Deliverable

`astra_out_js/CLAUDE_BLOCKER_B_ECPUBKEY_CONSTRUCT.md`:
- Available ECPublicKey constructors/factories (with signatures)
- Required parameters and how to obtain them
- Sample bytecode sequence to construct ECPublicKey from raw `04||X||Y` bytes
- Any dependencies (ECCryptoSystem, ECPoint, etc.)
