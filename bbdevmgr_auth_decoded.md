# BbDevMgr.exe Auth Protocol — Decoded

## Architecture (corrected)

### Corrected IAT mapping (PE import verification)

| IAT Address | Function |
|-------------|----------|
| 0x456000 | CryptGenKey |
| 0x456004 | CryptImportKey |
| 0x456008 | CryptDecrypt |
| 0x45600C | CryptEncrypt |
| 0x456010 | CryptAcquireContextA |
| 0x456014 | CryptDestroyKey |
| 0x45603C | CryptGetProvParam |
| 0x456040 | CryptGetKeyParam |
| 0x456048 | OpenSCManagerA (NOT CryptEncrypt!) |
| 0x456078 | CryptGenRandom |
| 0x45607C | CryptExportKey |

**Previous analysis guessed the IAT mapping wrong** — the function at 0x408073
is `InstallService()`, not an auth function.

### Transport layer (corrected)

The three BSS arrays are **per-device BbHostComm DLL function pointers**, NOT
opcode dispatch tables:

| Base address | Function loaded via GetProcAddress |
|---|---|
| 0x4801EC[dev_idx] | BbHostCommSend |
| 0x480204[dev_idx] | BbHostCommStop |
| 0x48021C[dev_idx] | BbHostCommStart |

The vtable[8] at 0x4173E6 is the **send** function:
```
movzx eax, byte ptr [ebx + 0x78]   ; device index
call [eax*4 + 0x4801EC]            ; BbHostCommSend for this device
```

### Receive path

Callback 0x40695B (registered with BbHostCommStart) creates Channel Manager
objects (vtable 0x45D1D4) and routes received data to registered handlers.
Function 0x413116 dispatches by **channel ID** (0–255) to per-channel handlers.

### Channel protocol opcodes (30 entries at 0x471840)

| # | Name | Direction |
|---|------|-----------|
| 0 | RESET_REPLY | ← device |
| 1 | INFO_REQUEST | → device |
| 2 | INFO_REPLY | ← device |
| 3 | CHANNEL_OPEN_REQUEST | → device |
| 4 | CHANNEL_OPEN_ACK | ← device |
| 5 | CHANNEL_OPEN_NAK | ← device |
| 6 | CHANNEL_OPEN_READY | ← device |
| 7 | CHANNEL_TERM_REQUEST | → device |
| 8 | CHANNEL_TERM_ACK | ← device |
| 9 | CHANNEL_TERM_NAK | ← device |
| 10 | CHANNEL_AUTH_CHALLENGE | ← device |
| 11 | CHANNEL_AUTH_RESPONSE | → device |
| 12 | CHANNEL_AUTH_SUCCESS | ← device |
| 13 | CHANNEL_AUTH_FAILURE | ← device |
| 14 | CHANNEL_QOS_REQUEST | → device |
| 15 | CHANNEL_QOS_REPLY | ← device |
| 16 | DEVICE_FAILURE | ← device |
| 17 | CHANNEL_AUTH_RESPONSE_NO_UI | → device |
| 18 | QUERY_INFO_REQUEST | → device |
| 19 | QUERY_INFO_REPLY | ← device |
| 20 | LARGE_MESSAGE | both |
| 21 | CHANNEL_AUTH_CHALLENGE2 | ← device |
| 22 | CHANNEL_TERM_ALL | → device |
| 23 | INFO_EXTENDED_REQUEST | → device |
| 24 | INFO_EXTENDED_REPLY | ← device |
| 25 | INFO_EXTENDED_DYNAMIC_REQUEST | → device |
| 26 | INFO_EXTENDED_DYNAMIC_REPLY | ← device |
| 27 | UNKNOWN CODE3 | ? |
| 28 | CHANNEL_AUTH_RESPONSE2 | → device |
| 29 | CHANNEL_AUTH_FAILURE2 | ← device |

---

## Auth Crypto Protocol

### Key setup (0x40E959 — SetupKeyPair)

- **Crypto provider**: `"Microsoft Enhanced Cryptographic Provider v1.0"` (string at 0x45C23C)
- **Key container**: `"Bugdisp Container"` (string at 0x45C26C)
- **Global provider handle**: stored at BSS 0x480BC8
- **Critical section**: 0x480BCC (protects crypto operations)

Flow at 0x40E959:
1. `CryptGenKey(hProv, AT_KEYEXCHANGE=1, CRYPT_EXPORTABLE=1, &hKey)` at 0x40E999
   - Generates fresh RSA key pair each session
2. `CryptExportKey(hKey, 0, PUBLICKEYBLOB=7, 0, buf, &bufLen)` at 0x40E9DC
   - Gets size first (NULL buffer)
3. `LocalAlloc(LMEM_FIXED=0x40, size)` at 0x40E9FD
   - Allocates buffer for exported key blob
4. `CryptExportKey(hKey, 0, PUBLICKEYBLOB=7, 0, buf, &bufLen)` at 0x40EA2B
   - Exports the public key
5. `CryptDestroyKey(hKey)` at 0x40EA4C
   - Destroys the key handle (uses exported blob from now on)
6. Modifies the exported key blob at 0x40EA62:
   - Sets `blob[0x10] = 1` (first byte of actual key data, after PUBLICKEYBLOB header)
   - Zeros bytes 1–3 of key data
   - Some bit manipulation on the modulus

### Auth challenge handler (0x40EE74)

Called when CHANNEL_AUTH_CHALLENGE received:
1. `ParseTLVPairs(challenge_data, len, expected_count=2)` at 0x40E88A/0x40E8AA
   - Challenge contains 2 TLV (type-length-value) pairs
   - First TLV: device's encrypted data
   - Second TLV: expected algorithm ID match
2. Enter critical section 0x480BCC
3. Call SetupKeyPair with:
   - Container 1: `"Microsoft Enhanced Cryptographic Provider v1.0"`
   - Container 2: `"Bugdisp Container"`
   - Key type: AT_KEYEXCHANGE (1)
4. Call AuthCrypto at 0x40EB77 with:
   - hProv from [0x480BC8]
   - hKey from SetupKeyPair
   - **Algorithm = 0x6801 = CALG_RC4**
   - Challenge data (parsed TLV content)
   - Output pointer for session key

### Auth crypto function (0x40EB77)

This is the RSA key exchange + RC4 session key derivation:
1. `CryptGetProvParam(hProv, PP_ENUMALGS_EX=0x16, ...)` — enumerates algorithms
   in a loop until finding the matching algo ID
2. `CryptGenKey(hProv, algid=CALG_RC4, 0, &hSessionKey)` at 0x40EC21
   - Generates an RC4 session key
3. `CryptGetKeyParam(hSessionKey, KP_KEYLEN=9, ...)` at 0x40EC5A
   - Validates key length matches expected
4. `CryptGetKeyParam(key2, KP_ALGID=7, ...)` and `KP_KEYLEN=9` at 0x40ECD8/0x40ED0D
5. `CryptGenRandom(hProv, padding_len, buffer)` at 0x40EDB4
   - Random padding for PKCS#1 RSA
6. Manual PKCS#1 v1.5 padding construction at 0x40EDDA-0x40EDF4:
   - `buffer[0] = 0x00`
   - `buffer[1] = 0x02` (PKCS#1 type 2 — encryption)
   - Random non-zero fill
   - `buffer[key_size - data_len - 1] = 0x00` (separator)
7. `CryptImportKey(hProv, padded_data, len, hPubKey, 1, &hEncKey)` at 0x40EE06
   - Imports the session key encrypted with RSA

### Auth response builder (around 0x40CB30)

After crypto setup:
1. Calls 0x40EE74 to process challenge and derive session key
2. Copies challenge response data with memcpy
3. `CryptEncrypt` via wrapper at 0x40E7E4:
   - Uses key from `[this->crypto_state + 0x1C]`
   - Encrypts the response payload
4. Sends via 0x41217C (channel send with opcode=AUTH_RESPONSE)
5. On success: extracts flag from `[this->crypto_state + 0x2C] >> 1 & 1`
   into `[this->crypto_state + 0x18]`

### Session encryption (after auth)

Once auth succeeds:
- Key handle at `[this + 0xB0] + 0x1C` = RC4 session key for SENDING
- Key handle at `[this + 0xB0] + 0x20` = RC4 session key for RECEIVING
- CryptEncrypt wrapper at 0x40E7E4 (called from 0x40CBD8 for send)
- CryptDecrypt wrapper at 0x40E813 (called from 0x40D80F for receive)
- Both wrappers pass: `Final=0, Reserved=0, hHash=0` → streaming RC4

---

### TLV format (from ParseTLVPairs at 0x40E88A and SingleTLV at 0x40E841)

Challenge data is a stream of length-type-value entries:
```
[varint: data_length]
[varint: type_id]
[data_length bytes: value]
...repeat...
```

Varint encoding (like protobuf): LSB first, 7 bits per byte, bit 7 = continuation.

The auth handler searches for type_id=2. The value of that entry = **RC4 session key**.

### Challenge payload format (from 0x40CAC0)
```
[0:2] = u16 LE: len1 (first data section length)
[2:4] = u16 LE: len2 (second data section length)
[4:4+len1] = first data section (TLV stream, processed by ProcessChallenge)
[4+len1:4+len1+len2] = second data section
```

### Auth response format (from 0x40CB87–0x40CBD8)
```
[0:2] = u16 LE: len1 + len2 + 4 (total payload length)
[2:4] = u16 LE: len1 (echoed from challenge)
[4:6] = u16 LE: len2 (echoed from challenge)
[6:6+len1+len2] = RC4_encrypt(challenge_data) using send_key
```

The encrypted data is a copy of the ORIGINAL challenge data (both sections),
encrypted in-place with the RC4 session key.

### CRITICAL FINDING: RSA is a no-op (e=1)

SetupKeyPair (0x40E959) generates an RSA key pair, exports the PUBLICKEYBLOB,
then **sets the public exponent to 1** (0x00000001). It re-imports this modified
blob via CryptImportKey.

With e=1: `C = M^1 mod N = M`. The RSA "encryption" is the identity function.

AuthCrypto (0x40EB77) builds a SIMPLEBLOB with:
- bType = 1 (SIMPLEBLOB)
- bVersion = 2
- aiKeyAlg = CALG_RC4 (0x6801)
- aiPubKeyAlg = CALG_RSA_KEYX (0xA400)
- encrypted_key = **challenge_data reversed** (little-endian CryptoAPI convention)

CryptImportKey with the e=1 RSA key "decrypts" this blob — which is a no-op —
yielding the challenge data as the RC4 session key material.

**The RC4 session key IS the challenge data (the TLV type=2 entry).**

### Session key derivation (corrected)

Both send and receive keys are derived from the SAME challenge data:
1. First call: ProcessChallenge(data, len1, &recv_key_at_crypto[0x20])
2. Second call: ProcessChallenge(data, len1, &send_key_at_crypto[0x1C])

Both produce the SAME RC4 key (from the same TLV type=2 entry). Each direction
maintains a separate RC4 stream state.

---

## Replay from Linux — TRIVIAL

The auth is effectively:
1. Receive AUTH_CHALLENGE containing a nonce (~16 bytes) in TLV format
2. Use the nonce as the RC4 session key
3. Encrypt the entire challenge data with RC4(nonce)
4. Send back as AUTH_RESPONSE
5. All subsequent data encrypted with RC4 (separate stream state per direction)

**No RSA needed. No key exchange. Just extract the nonce and use it as the RC4 key.**

### Packet format (from SendPacket at 0x41217C)
```
[0]    = 0x00 (reserved)
[1]    = 0x00 (reserved)
[2:3]  = u16 LE: total_length (payload + 8)
[4]    = command byte
[5]    = channel_id
[6]    = flags byte
[7]    = sequence number
[8:]   = payload
```

### CHANNEL_OPEN_REQUEST format (corrected 2026-11-28)

BbDevMgr.exe at 0x412743-0x412750 sends CHANNEL_OPEN_REQUEST with:
- cmd = 3 (CHANNEL_OPEN_REQUEST)
- channel_id = **0xFF** (not 0 or 1)
- flags = 0
- **NO PAYLOAD** (no channel name string)

Previous attempts that sent a channel name as payload CRASHED the device.
The modem firmware expects a bare 8-byte header with no extra data.

### Replay plan (corrected)
1. Open RIM Bypass socket via Barry (or raw USB EP2)
2. Send INFO_REQUEST (opcode 0x01) to verify connectivity
3. Send CHANNEL_OPEN_REQUEST (opcode 0x03, channel_id=0xFF, NO payload)
4. Receive CHANNEL_OPEN_ACK (0x04) + AUTH_CHALLENGE (0x0A)
5. Parse TLV: extract type=2 value = RC4 nonce
6. RC4(nonce) encrypt the challenge data
7. Send AUTH_RESPONSE (opcode 0x0B) with encrypted data
8. Receive AUTH_SUCCESS (0x0C) or FAILURE (0x0D)
9. If success: send JAVADIAG_DUMP (0x93, UNGATED) via LARGE_MSG (opcode 0x14)
10. Use JavaDiag sub-protocol to dump/write NVS property 0x32
