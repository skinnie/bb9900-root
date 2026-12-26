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

## Phase 2 progress (MAIN UPDATE 12) — getter RESOLVED, host-write mechanism analyzed
- 342 template (m1_assemble.ext_writer): host = this.field20.slot39() [getDomainName]; if null -> normal path;
  else write server_name: outer_len=hostlen+33; type 0x0000; ext_len=hostlen+5; list_len=hostlen+3; name_type 0;
  name_len=hostlen (via stringlength 0xd9); host bytes via buffer slot41 (de a5, argc2). Also writes sig_algs/
  groups/point_formats. Terminates goto_w normal.
- 1098 CONFIRMED PORTS: `6714 de9c` (this.field20.getDomainName, slot39 argc1) present at 0x1e01,0x1e1e,0x1e2d,
  0x1e3c,0x1f38,0x204a,0x2a1d,0x384b,0x3bf7 (clientHello + cert paths). stringlength=0xd9 confirmed.
  getDomainName returns a String (342 applied stringlength to it; 1098 uses it with member calls).
- OPEN: host-bytes WRITE. 342 used buffer.slot41(String) short-form, but that is the 342 BUFFER vtable; 1098's
  output buffer writes variable data via member-fixup `01ffff02` (buffer.write(byte[]), as clientHello session-id
  write @0x1f90/0x1f96), NOT a short slot. 1098 TLSUtilities static writers are only int widths (0x12 two-byte,
  0x2c three-byte, 0x54 common single, 0x6c, 0xc0) -- no String/opaque static writer found.
  Two viable 1098 paths for the host bytes:
    (A) find the 1098 output-buffer class's write-String / write-byte[] short-slot (de XX) -> no fixup; preferred.
    (B) String.getBytes() + buffer.write(byte[]) via member-fixup `01ffff02` use-sites in cave_ext, registered
        NET-ZERO by repointing dead sites (same mechanism as the combined data patch). Grows data-patch scope.
- cave_ext may grow to 228B (MAIN UPDATE 12): shift cave_ske/keyex_tls/keyex_ssl/ccs right by (new_ext_len-148)
  and recompute every entry goto_w + cave_ske/keyex goto_w + data-patch cave_ske read sites (base shifts).
  NOTE: growing cave_ext shifts cave_ske base -> its read-site operand offsets (0x4007.. ) move -> the data
  patch's virtualRoutineFixups member58/59 adds must use the NEW ske base. Recompute in patch_image when ext grows.

## RESOLVED (MAIN UPDATE 14): host-write = DataBuffer.writeStringBytes(String,int,int) slot30 (de 7b, argc4)
0x2998 was phantom. Host bytes written by `aload_1; aload_3; iconst_0; iload_4(hl); de 7b` -- a short-form
vtable call, NO fixup/classref/data patch. cave_ext now 202B; server_name emitted with name_type packed via
write3(hl); null-host branch falls back to the 4 base extensions (342 ext_writer shape). clientHello frame
(maxStack=6, maxLocals=13) already covers it -> no header bump. ext_bytesim.py simulates both paths and the
TLS parser confirms server_name structure for host_len in {1,11,64,255}. VALIDATED 70/70.
