# M2 AES-GCM 342 — follow-up: argv=5 call, no methodref needed

Your verified module map and bytecode are good. The `invokevirtual_short` argc≤4 limit is real, but you do **not** need to add a methodref entry or wrapper for `AESEncryptorEngine.encrypt`.

## Use `invokenonvirtual_lib` (direct external call)

`AESEncryptorEngine.encrypt(byte[],int,byte[],int)` is `public final`. External `invokenonvirtual_lib` encoding is:

`04 <module> <routineLE16> <parm>` (parm includes receiver)

For 342 `AESEncryptorEngine`:
- module = `0x03` (`net_rim_crypto-1`)
- routine = `0x06e6`
- parm = `5` (receiver + 4 args)

So the call bytes are:

```
04 03 e6 06 05
```

This bypasses the 4-argument `invokevirtual_short` limit and avoids methodref/vtable-slot uncertainty. Existing RIM bytecode uses external nonvirtual direct calls for final methods (example: `CFBEncryptor` calls `AESEncryptorEngine.encryptBulkData` with 6 args via `invokenonvirtual`). Confirm the exact call encoding against a real 342 direct nonvirtual call before emitting it.

Also confirm the constructor overload you use:
- `AESEncryptorEngine.<init>(AESKey,int)` is routine `0x073e`, parm `3` (`06 03 3e 07 03`) — verify `int` is block size 16.
- Simpler overload `<init>(AESKey)` exists at `0x088f` (`06 03 8f 08 02`) and defaults block size to 16.
- Remember the object-creation pattern needs `new_lib`, `dup`, args, `invokespecial_lib` (the sample in the previous summary omitted `dup`; keep stack balanced).

Example sequence skeleton (verify stack order/signatures with your analyzer):

```
new AESKey + dup + keyBytes + 06 04 97 03 02  ; leaves AESKey on stack? arrange local
new AESEncryptorEngine + dup + AESKey + bipush16 + 06 03 3e 07 03
...
receiver, in[], inOff, out[], outOff + 04 03 e6 06 05
```

Verify `AESKey.<init>(byte[])` is routine `0x0397`, parm `2` (`06 04 97 03 02`) from the 342 binary.

## Continue with the remaining M2 deliverables

1. Use `04 03 e6 06 05` for AES block encryption and finish the GHASH/CTR/GCM bytecode with exact stack/branch checks.
2. Provide the real 342 record-layer/key-schedule patch sites:
   - `getConnectionState` AEAD/GCM marker and sets of fields (no MAC key, 16-byte key, 4-byte implicit IV)
   - key expansion / sequence-number handling
   - encrypt/decrypt record handlers (nonce = implicit IV || explicit 8-byte nonce, AAD = seq(8)||type(1)||ver(2)||len(2), tag 16 bytes, explicit nonce on wire, length adjustments)
3. Produce complete assembled BBVM bytes with maxStack/maxLocals updates, cave placement, and scan-page tokens if any new pages are used.
4. Add NIST AES-GCM vectors for encrypt/decrypt (with AAD and multi-block plaintext), a bytecode stack/control checker, and a real patch builder/precheck table.

Still offline only: do not modify `/tmp/opencode/web`, `/tmp/opencode/patch_image.py`, or touch the phone.
