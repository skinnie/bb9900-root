# cave_ext SNI (server_name) — Phase 2 finding (MAIN UPDATE 11)

## Finding: stock 1098 clientHello writes NO SNI.
Original extension writer (0x1f9a..0x1fe3, replaced by cave_ext) writes renegotiation_info (0xff01) ONLY:
  if field0x18==0: skip all extensions (ifeq).
  else: total_ext_len = len(field0x19)+5; type 0xff01; ext_len=len+1; if len>0 write field0x19.len + field0x19 else write 0x00.
No server_name (0x0000), no supported_groups/sig_algs/ec_point_formats in STOCK.
cave_ext (M1) writes reneg + supported_groups(0x000a) + signature_algorithms(0x000d) + ec_point_formats(0x000b),
but currently NO server_name either.

## Consequence: SNI must be ADDED (not "preserved") so modern SNI-requiring servers get the right cert.
Needs: (a) a getter for the target hostname bytes on the handshake object (this/aload_0), (b) a relocatable
writer that emits server_name: ext type 0x0000, ext_len, server_name_list_len(2), name_type 0x00,
name_len(2), <host bytes> (variable -> length-prefixed copy loop or helper), (c) include its length in the
total-extensions-length field, (d) keep cave_ext within the verifyCert cave free space (80B left: 385/465 used).

## TODO: locate the hostname getter (see search below) and design the relocatable SNI writer.
