# 1098 M1 repack + code-patch plan (V9 final emission)

## verifyCert cave layout (host SSLHandshakeUtilities.verifyCertificateCapabilities 0x3f71..0x4142, 465 B)
  cave_ext        @0x3f71..0x4005 (148 B)   [MUST stay: clientHello splice target; returns goto_w 0x1fe4 (verified)]
  cave_ske        @0x4005..0x4079 (116 B)   [goto_w 0x289d; reads member58/59 + String classref]
  cave_keyex_tls  @0x4079..0x40a9 (48 B)    [normalize EC->key 0x01; goto_w 0x5f1a (live tail); NO fixups]
  cave_keyex_ssl  @0x40a9..0x40d9 (48 B)    [normalize EC->key 0x01; goto_w 0x13e6 (live tail); NO fixups]
  cave_ccs        @0x40d9..0x40f2 (25 B)    [position-independent; no fixups]
  used 385 B <= 465 B ; free 0x40f2..0x4142 (80 B)
## WTLS cave
  cave_cke        @0xbe69..0xbf0a (161 B)   [WTLSRecordProtocol.read, 968 B dead]

## code patches (byte-final)
  inline  0x3f70   41 -> 1f                 (verifyCert trust-bypass, opens cave)
  inline  0x764a   8a -> 8c                 (getCipherSuites ishr)
  splice  0x1f9a   671893 -> a2d61f         (clientHello -> cave_ext 0x3f71; ret 0x1fe4) [unchanged]
  entry   0x5f15   -> a263e1                (getKeyExchangeAlgorithm TLS -> cave_keyex_tls 0x4079; keep dd@0x5f14; maxStack->3)
  entry   0x13e1   -> a2c72c                (getKeyExchangeAlgorithm SSL -> cave_keyex_ssl 0x40a9; keep dd@0x13e0; maxStack->3)
  entry   0x42cf   -> a209fe                (checkCipherSuite -> cave_ccs 0x40d9; keep 0e@0x42ce)
  entry   0x701c   -> a24c4e                (clientKeyExchange EC arm -> cave_cke 0xbe69; over b9ffff..athrow)
  switch  0x2480   16 00 -> 85 1b          (SKE tableswitch@0x2477 targets[1]/id1 -> cave_ske 0x4005;
                                             size-neutral disp edit. id1 reached by EC suites normalized to
                                             key 0x01->Byte(1); real RSA=id1 sends no SKE so arm is EC-only.
                                             Do NOT patch 0x2496 in place: ids 3,4 also target it.)
  switch  0x6fc8   18 00 -> 54 00          (CKE lookupswitch@0x6fc3 key1 -> EC arm 0x701c -> cave_cke;
                                             size-neutral disp edit. DEVICE-DEPENDENT: real RSA(id1) CKE also
                                             routes here; 342 device-verified acceptable. See key_exchange_map_1098.md.)

## data patch (combined, PROVEN net-zero, dataSize 31784) -- see combined_data_patch_1098.md
  virtualRoutineFixups: reads member59x4/member58x1 (dead DH) + writes member52x2/member53x1 (dead WTLS)  delta 0
  classCodeFixups: DataBuffer in-place + String move x2 (dead WTLS DB sites)  delta 0
  keyex caves add ZERO data-patch entries (reuse live map.get/checkcast fixups)

## remaining to READY
  - SKE EC arm (keyex-id consistency) -> cave_ske entry goto_w
  - maxStack/maxLocals header bumps for cave_ske (EC object build) + cave_cke
  - integrated patch_image_1098.py (apply code+data w/ original-byte prechecks, offline, to scratch image)
  - validate_m1_1098_v9.py (decode all handlers, cave fit/overlap, goto_w targets, data reparse 31784, M1 33/33, NIST/TLS)
  - cave_ext SNI-preservation final check (return 0x1fe4 exact, server_name retained)
  - device-dependent: KEY_EXCHANGE_MAP 0x2f->ECDHE entry, scan bases, runtime checks
