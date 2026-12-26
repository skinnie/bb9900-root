# 1098 CKE EC path — size-neutral design (V9 Update-3)

Port of device-verified 342 `cke_ec_rsa_handler`, restructured so NO data-section growth is needed.

## 1098 clientKeyExchange structure (traced @0x6fab)
- `enter`; guard (getfield10; slot4c; if eq skip else `this.<0x2ccf>` return).
- getfield0x1d; `slot84` -> DataBuffer-ish (local1); `slot2c` -> kexid (local2 = iload_2).
- `lookupswitch_short` @0x6fc3 on kexid.
- RSA arm @0x6fe0:
  - `new DataBuffer`(b9ffff/06ffffff01 FIXUP) -> local3 (astore_3).
  - write type 0x10: aload_3; bipush 0x10; **member52** DataBuffer.write(int) @operand 0x6fee.
  - aload_3; iconst_0; `writeIntegerThreeBytes`(TLSUtilities 0x712c) placeholder.  [08 0a 40 2c71]
  - 0x6ff8 aload_0; `generatePremasterSecret` (de 58 = slot22) -> local4 (astore_4).
  - 0x6ffc aload_3; aload_4; arraylength; `writeIntegerTwoBytes`(0x7112) 2-byte len. [08 0a 40 1271]
  - **0x7004 aload_3; aload_4; member53 DataBuffer.write(byte[]) @operand 0x7007 (BODY WRITE)**
  - 0x700a aload_0; aload_3; `this.write` (de 75 = slot29).
  - goto 0x7037.

## Write-member fixup constraint (why full replacement is NOT size-neutral)
- DataBuffer.write(int)=member52 (ref 065b29276f4b0548); write(byte[])=member53 (ref 065b29279d4b0548).
- member52 has ZERO sites in the WTLS cave region; member53's region sites (0xb048,0xc1e0,0xc330,0xc59c)
  are OUTSIDE the 0xbe69 cave. => no dead write-sites to repoint. A full-method cave replacement would
  need NEW write fixups => dataSize growth. REJECTED (size-neutral mandate).

## Size-neutral EC path (REUSE live sites)
Insert EC compute so it REJOINS the RSA write code at the live member53 body-write (0x7004):
1. Shared prologue 0x6fe0..0x6ff7 (DataBuffer build + type 0x10 + 3-byte placeholder) — shared by both.
2. At 0x6ff8 branch on kexid==EC -> cave_cke (else fall through to generatePremasterSecret).
   [exact insertion mechanism = part of repack; candidate: EC switch arm already dispatches, route it to
    cave_cke which runs steps 3-5 then `goto 0x7004`.]
3. cave_cke (all RELOCATABLE tokens):
   - curve = new ECCryptoSystem(runtime "EC256R1" String)   [b9 03 1e ... ; String via b9 01 4f + 06 01 84 ba 02]
   - keyPair = new ECKeyPair(curve)                          [b9 03 21 ; 06 03 80 2f 02]
   - priv = keyPair.getECPrivateKey()                        [04 03 f9 2e 01]
   - serverPub = (ECPublicKey) this.field7                   [getfield7 ; c2 03 23 checkcast]
   - premaster = ECDHKeyAgreement.generateSharedSecret(priv, serverPub, false)  [08 07 2a a7 39]
   - this.field10 = premaster                                [putfield 10]
   - point = keyPair.getECPublicKey().getPublicKeyData(false) -> local4 (astore_4)
            [04 03 e7 2e 01 ; iconst_0 ; 04 03 e8 31 02]
   - write 1-byte point length: aload_3; aload_4; arraylength; DataBuffer.writeByte(int)
            [de <SLOT>  -- OPEN: DataBuffer.writeByte vtable slot; 342 used slot 58 = de e9;
             1098 OR55 but slot != OR (de-slot is vtable index, not ordinal); confirm via DataBuffer vtable]
   - goto 0x7004   (REUSE live member53 body-write + this.write; no new write fixup)

## Tokens status
All resolved & relocatable EXCEPT the single open value:
  **DataBuffer.writeByte invokevirtual_short slot** (candidate de e9 = slot58 argc1, 342 parity; verify
  against 1098 net_rim_cldc DataBuffer vtable before emitting).
Reads for cave_ske already planned via repointed dead member58/59 (size-neutral).

## Remaining pipeline
confirm writeByte slot -> emit cke bytes -> SNI cave_ext -> repack 5 handlers (0x3f71..0x4142, 465B) incl
clientHello splice + all goto_w/read-site recompute -> apply member58/59 read repoint via
data_roundtrip_1098.py (verify 31784B) -> validator (stack/CF/branch/fixup re-parse) -> patch image -> READY.

## Update (writeByteArray discovery)
- crypto-10 has STATIC `writeByteArray(DataBuffer, byte[])` @rout 0x2998 (OR3): wrapper = if arr==null
  write empty else buf.write(arr). RELOCATABLE (invokestatic_lib) -> EC point BODY can be written via this
  static, removing the member53 dependency entirely (cleaner than join-at-0x7004).
- Two operand values still need reading from an ACTUAL crypto-10 call site (member-name list is not a call
  site): (a) writeByteArray invokestatic_lib module/token; (b) DataBuffer.writeByte invokevirtual_short
  vtable slot for the 1-byte point-length (342 used de e9 = slot58 argc1; de-slot is vtable index != OR55).
  NEXT: scan code.bin with coddis_1098 for invokestatic->writeByteArray and invokevirtual_short->writeByte
  sites, read operands. Then cke is fully emittable size-neutral.
