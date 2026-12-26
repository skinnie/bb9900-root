# 1098 M1 combined data patch — PROVEN size-neutral (dataSize stays 31784, no re-sign)

All repoints replace/move DEAD fixup sites; net table-size delta = 0 (verified via data_roundtrip_1098.py).

## virtualRoutineFixups (delta 0 — in-place replace, count unchanged)
cave_ske reads (final base 0x4005):
  member59 readUnsignedByte: dead DH 0x25d2,0x25d8,0x25ed,0x25f3 -> 0x4007,0x400d,0x4013,0x4019
  member58 readFully:        dead DH 0x25e8              -> 0x4024
cave_cke writes (base 0xbe69):
  member52 write(int):  dead WTLS 0xacdd,0xafd4 -> 0xbe77,0xbefb
  member53 write(byte[]):dead WTLS 0xc330       -> 0xbf02

## classCodeFixups (net-zero assignment, table stays 1116 B)
  DataBuffer in-place: remove dead WTLS DB site 0xacd0 -> add cke DataBuffer site 0xbe6a (DataBuffer entry 0x5b06)
  String move #1: remove dead WTLS DB 0xad78 -> add ske String site 0x402c (String entry 0x5a66)
  String move #2: remove dead WTLS DB 0xae9e -> add cke String site 0xbe86 (String entry 0x5a66)

VERIFIED: virtualRoutineFixups delta 0; classCodeFixups delta 0; all 4 tables reparse at 31784.
(Note: cave_ske final base is 0x4005 ONLY after keyex/ssl are repacked; see repack blocker below.)
