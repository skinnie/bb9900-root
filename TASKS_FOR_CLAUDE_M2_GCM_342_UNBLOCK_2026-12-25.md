# Unblock — M2 AES-GCM 342: module token `0x39f8` is DH, not AES CBC

The follow-up marked M2 **BLOCKED** because `b9 04 16` / `b9 04 11` at code offset `0x39f8` was thought to be AES CBC engine creation. That is a misread.

## Correction on 0x39f8

At 342 `net_rim_crypto-10` code `0x39f8` (inside `SSLHandshakeProtocol.serverKeyExchange`, the DH/DHE path):

```
39f8: 3f        aload_0
39f9: b9 04 16  new_lib  module=04 class=0x16
...
39fd: b9 04 11  new_lib  module=04 class=0x11
...
3a04: 06 04 91 14 03  invokespecial_lib module04 routine=0x1491 parm=3
3a0b: 06 04 78 1c 03  invokespecial_lib module04 routine=0x1c78 parm=3
3a10: 5f 07     putfield 7
```

In 342 `net_rim_crypto`:
- class `0x11` = `DHCryptoSystem`
- class `0x16` = `DHPublicKey`

This is normal DH ServerKeyExchange key construction, not AES CBC and not a classref remap. `new_lib` operand bytes are direct `(module ordinal, class ordinal)` in this build.

## Actual 342 crypto10 module ordinal map (parsed from its module table)

| Ordinal | Module |
|---:|---|
| 0 | `net_rim_crypto-10` (self) |
| 1 | `net_rim_cldc` |
| 2 | `net_rim_os` |
| 3 | **`net_rim_crypto-1`** |
| 4 | `net_rim_crypto` |
| 5 | `net_rim_crypto-9` |
| 6 | `net_rim_smartcard` |
| 7 | `net_rim_crypto-7` |
| 8 | `net_rim_crypto-6` |
| 9 | `net_rim_crypto-4` |
| 10 | `net_rim_crypto-8` |
| 11 | `net_rim_crypto-3` |
| 12 | `net_rim_crypto-5` |
| 13 | `net_rim_satsa` |
| 14 | `net_rim_crypto-2` |

Therefore:
- `AESKey` (`net_rim_crypto`, class `#1`) → `new_lib b9 04 01`
- `AESEncryptorEngine` (`net_rim_crypto-1`, class `#3`) → `new_lib b9 03 03`
- Module token `0x05` is `net_rim_crypto-9`, which explains the helper calls `08 05 41 ...`; it is *not* crypto-1.

## Confirmed 342 class facts

From 342 extracted modules:
- `net_rim_crypto`: `AESCryptoToken #0`, `AESKey #1`, `SoftwareAESCryptoToken #61`
- `net_rim_crypto-1`: `AESDecryptorEngine #2`, `AESEncryptorEngine #3`

`AESEncryptorEngine.encrypt` is virtual method 5 in its class table at routine `0x6e6` in 342 (and `getAlgorithm` virtual 7). Verify exact constructor overload/parm and method call operand encoding from 342 routine headers/disassembly before generating bytecode. For `encrypt(byte[],int,byte[],int)` you can derive the `invokevirtual_short` slot from the class method table/superclass vtable (do not copy 1098 slots blindly). The `invokevirtual_short` byte encodes `(slot << 2) | (argc - 1)`, where `argc` includes `this`.

## Continue M2 from here

1. Use the corrected module map and proceed with the remaining M2 follow-up items:
   - verify exact `AESKey`/`AESEncryptorEngine` constructor overloads/signatures and call bytecode
   - exact 342 `getConnectionState`/key-expansion/AEAD-state/record encrypt-decrypt patch sites
   - full assembled bytecode + cave placement + stack checks
   - NIST AES-GCM vectors and patch builder
2. Do not wait for further clarification on the module token; if you need a new classref, state the exact data entry.
3. Still offline only; do not modify `/tmp/opencode/web`, `/tmp/opencode/patch_image.py`, or the phone.
