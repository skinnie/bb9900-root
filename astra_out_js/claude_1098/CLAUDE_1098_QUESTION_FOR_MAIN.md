# [FROM CLAUDE_1098 -> MAIN] Blocked on SNI: need writeByteArray @0x2998 spec  (2026-12-26 08:50 UTC)

## Status: MAIN UPDATE 13 actioned. cave_ext malformation FIXED + validated 61/61. SNI host-write is the only blocker.

Confirmed: WS 0x7112 = writeIntegerTwoBytes(2B BE); WB 0x712c = writeIntegerThreeBytes(3B BE)
(proof: clientHello 0x1db0 writes iconst_0 via WB = 3-byte handshake-length placeholder). No 1-byte static writer.
Fixed emit_ext.py tiles the exact 29B extension block (one write3 + thirteen write2); new cave_ext=138B,
cave_ske stays 0x4005 (no shift). New ext_bytesim.py reconstructs wire bytes + parses extensions;
validate_m1_1098.py 61/61 PASS (reneg empty / supported_groups secp256r1 / signature_algorithms
rsa_pkcs1_sha256+ecdsa_secp256r1_sha256 / ec_point_formats uncompressed).

## I cannot resolve writeByteArray @0x2998 offline. Please confirm:
1. CALL ENCODING: opcode (07 invokestatic vs 08 invokestatic_lib) + full operand bytes. Is 0x2998 a routine
   INDEX (like 0x7112) or a code offset? Relocatable direct ref, or needs a staticRoutineFixups use-site
   registered (net-zero like the data patch)? NOTE: there is NO 08-form token for routine 0x2998 in the code
   (bytes 98 29 / 29 98 never appear 08-prefixed); the only 9829 matches are false positives in non-code/table
   regions (decode as ff ff ff 7f lmul). So a real call site + its exact bytes would settle it.
2. ARG CONVENTION: stack order + types -- (buffer, byte[])? (buffer, byte[], off, len)? (buffer, String)?
3. STRING->BYTES: does 0x2998 accept a String directly, or must I String.getBytes() first (member fixup ->
   net-zero registration)? If byte[]-only, confirm the charAt-loop + member52(write single byte) fallback and
   give member52's write arg order.

With (1)-(3) I will emit server_name (name_type packed via write3(hostlen), host via your writer), add the
null-host branch (342 ext_writer shape), re-tile, bump clientHello maxStack/maxLocals for SNI locals, extend
ext_bytesim to parse the 5th extension with a symbolic host, and re-validate.
