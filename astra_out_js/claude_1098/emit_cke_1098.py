#!/usr/bin/env python3
"""Assemble 1098 CKE EC path (ClientKeyExchange ECDHE), byte-final.

Port of device-verified 342 cke_ec_rsa_handler (EC branch) to 1098 tokens. The RSA path is
PRESERVED in-place (clientKeyExchange method 0x6fab); only the EC key-exchange switch arm
(0x701c, currently throws) is repointed by goto_w into this cave in dead WTLS space
(WTLSRecordProtocol.read, 0xbe69..0xc231, 968 B). The cave builds the full EC ClientKeyExchange
message and sends it, computing+storing the ECDH premaster (field10).

Frame: reached mid-method via goto_w -> no `enter`; ends with `return`. this = aload_0.
Locals used (free after the switch dispatch): 3=buf, 4=curve, 5=keyPair, 6=scratch(premaster/point).

cldc (mod1) classes via classRef fixup (b9 ff ff); cldc routines direct (06 01 ...). EC objects
mod3 direct (b9 03 / 06 03). Writes via DataBuffer.write member52(int)/member53(byte[]) (01 ff ff 02),
registered by repointing dead-WTLS member52/53 sites. 3-byte handshake length + send via the same
TLSUtilities.writeIntegerThreeBytes + this.write(slot0x75) the RSA path uses (backpatch by this.write).

Tokens (verified this session):
  new DataBuffer     b9 ff ff            DataBuffer.<init>()   06 01 89 4b 01 (mod1 rout 0x4B89)
  new String         b9 ff ff            String.<init>(byte[]) 06 01 84 ba 02 (mod1 rout 0xBA84)
  new ECCryptoSystem b9 03 1e            ECCS.<init>(String)   06 03 82 2b 02
  new ECKeyPair      b9 03 21            ECKeyPair.<init>(cs)  06 03 80 2f 02
  getECPrivateKey    04 03 f9 2e 01      getECPublicKey        04 03 e7 2e 01
  getPublicKeyData(false) 04 03 e8 31 02 checkcast ECPublicKey c2 03 23
  generateSharedSecret 08 07 2a a7 39    writeIntegerThreeBytes 08 0a 40 2c 71
  DataBuffer.write   01 ff ff 02 (member52 int / member53 byte[])  this.write  de 75 (slot29)
"""
EC256R1 = bytes("EC256R1", "ascii")


def asm(cave_base):
    b = bytearray()
    def e(*xs):
        for x in xs: b.append(x)
    def eh(h): b.extend(bytes.fromhex(h.replace(' ', '')))

    # buf = new DataBuffer(); astore_3
    e(0xb9, 0xff, 0xff, 0xcf); eh('0601894b01'); e(0x58)      # new DataBuffer(cref); dup; <init>(); astore_3
    # buf.write(0x10)  handshake type ClientKeyExchange  (member52: write(int))
    e(0x42, 0x24, 0x10); eh('01ffff02')                        # aload_3; bipush 0x10; write(int)
    # writeIntegerThreeBytes(buf, 0)  3-byte handshake-length placeholder
    e(0x42, 0x23); eh('080a402c71')                            # aload_3; iconst_0; writeIntegerThreeBytes
    # curve = new ECCryptoSystem(new String("EC256R1")); astore_4
    e(0xb9, 0x03, 0x1e, 0xcf)                                  # new ECCryptoSystem; dup
    e(0xb9, 0xff, 0xff, 0xcf)                                  # new String(cref); dup
    e(0x24, 0x07, 0xa5, 0x02)                                  # bipush 7; newarray byte
    for i, ch in enumerate(EC256R1):
        e(0xcf, 0x24, i, 0x24, ch, 0xb2)                       # dup; bipush i; bipush ch; bastore
    eh('060184ba02')                                           # String.<init>(byte[])
    eh('0603822b02'); e(0x59)                                  # ECCryptoSystem.<init>(String); astore_4
    # keyPair = new ECKeyPair(curve); astore_5
    e(0xb9, 0x03, 0x21, 0xcf, 0x43); eh('0603802f02'); e(0x49, 0x05)   # new ECKeyPair; dup; aload_4; <init>; astore_5
    # premaster = generateSharedSecret(keyPair.getECPrivateKey(), (ECPublicKey)this.f7, false); this.f10 = it
    e(0x33, 0x05); eh('0403f92e01')                            # aload_5; getECPrivateKey
    e(0x67, 0x07); eh('c20323')                                # aload_0.getfield7; checkcast ECPublicKey
    e(0x23); eh('08072aa739')                                  # iconst_0(false); generateSharedSecret -> byte[]
    e(0x49, 0x06)                                              # astore_6 (premaster)
    e(0x3f, 0x33, 0x06, 0x5f, 0x0a)                            # aload_0; aload_6; putfield field10
    # point = keyPair.getECPublicKey().getPublicKeyData(false); astore_6
    e(0x33, 0x05); eh('0403e72e01')                            # aload_5; getECPublicKey
    e(0x23); eh('0403e83102')                                  # iconst_0; getPublicKeyData(false) -> byte[]
    e(0x49, 0x06)                                              # astore_6 (client point)
    # buf.write(point.length)  1-byte EC point length  (member52: write(int))
    e(0x42, 0x33, 0x06, 0xa7); eh('01ffff02')                  # aload_3; aload_6; arraylength; write(int)
    # buf.write(point)  body  (member53: write(byte[]))
    e(0x42, 0x33, 0x06); eh('01ffff02')                        # aload_3; aload_6; write(byte[])
    # this.write(buf)  -- send handshake + backpatch 3-byte length (slot 0x75)
    e(0x3f, 0x42, 0xde, 0x75)                                  # aload_0; aload_3; this.write
    e(0x1f)                                                    # return

    out = bytes(b)
    # collect fixup sites for the combined size-neutral data patch
    sites = {'write_int_member52': [], 'write_bytes_member53': [], 'classref_DataBuffer': [], 'classref_String': []}
    i = 0
    db_seen = False
    while i < len(out) - 2:
        if out[i] == 0x01 and out[i+1] == 0xff and out[i+2] == 0xff:
            argc = out[i+3]
            op_prevprev = out[i-2] if i >= 2 else 0   # arraylength(a7) precedes the 1-byte len write
            # distinguish write(int) vs write(byte[]): both argc2; by preceding arraylength or not
            site = cave_base + i + 1
            # classify later by context: record raw with a hint
            sites.setdefault('_raw', []).append((site, 'arraylen' if out[i-1] == 0xa7 else 'plain'))
            i += 4
        elif out[i] == 0xb9 and out[i+1] == 0xff and out[i+2] == 0xff:
            site = cave_base + i + 1
            if not db_seen:
                sites['classref_DataBuffer'].append(site); db_seen = True   # first b9ffff = DataBuffer
            else:
                sites['classref_String'].append(site)                       # second b9ffff = String
            i += 3
        else:
            i += 1
    # classify write sites: type-byte write (bipush 0x10 before) + 1-byte len (arraylength before) = member52(int);
    # body write (aload_6 before, no arraylength) = member53(byte[])
    for site, hint in sites.pop('_raw'):
        off = site - cave_base
        prev = out[off - 2]     # byte before the 01 opcode (opcode is at off-1)
        if prev == 0xa7 or (off >= 3 and out[off-3] == 0x24 and out[off-2] == 0x10):
            sites['write_int_member52'].append(site)
        else:
            sites['write_bytes_member53'].append(site)
    return out, sites


if __name__ == "__main__":
    base = 0xbe69
    code, sites = asm(base)
    print(f"cave_cke @0x{base:x}: {len(code)} bytes (cave room 968 B)")
    print("  hex:", code.hex())
    for k, v in sites.items():
        print(f"  {k}: {[hex(x) for x in v]}")
