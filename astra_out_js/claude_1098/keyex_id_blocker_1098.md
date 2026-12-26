# SKE EC arm / keyex-internal-id — precise state (V9, MAIN UPDATE 8)

## Mechanism (now fully understood, from 342 device-verified get_keyex_patch)
getKeyExchangeAlgorithm(suite) = getstatic KEY_EXCHANGE_MAP (IntHashtable); map.get(key); checkcast Byte; areturn.
Returns a **Byte wrapping a keyex-id**. The M1 keyex cave normalizes suites C027/C023/003C -> int key **0x2f**,
then map.get(0x2f). So dispatch hinges on **what Byte (keyex-id) map[0x2f] holds**.

The connection stores that Byte; serverKeyExchange @0x2460 does getfield14.de88 -> connState (astore_2),
connState.de2c -> keyex-id (istore_3), then tableswitch @0x2477 on that id.

## SKE tableswitch @0x2477 (coddis: count=12, no low -> id indexes targets[0..11], else default)
  id 2 -> 0x24a2 (RSA arm) ; id 5-9,11 -> 0x25d0 (DH arm) ; id 1,3,4 -> 0x2496 (fail/alert) ; id 0,10 -> 0x2894
  default (i32 @0x247a, raw 0) -> fail path 0x2496
## CKE lookupswitch @0x6fc3 keys: 1,2, 0x0c,0x0d,0x10,0x11 ; EC ids 0x0c/0x0d/0x10/0x11 -> arm 0x701c (->cave_cke)

## THE GAP (correctness-critical; do NOT guess)
- EC keyex-ids on the CKE side are 0x0c/0x0d/0x10/0x11 (=12,13,16,17) -> ALL >= 12 -> OUT of SKE tableswitch
  range (0..11) -> hit SKE **default** (0x2496 fail). So EC SKE currently fails.
- map[0x2f]'s Byte value is UNKNOWN for 1098. Stock 1098 has NO `bipush 0x2f; put` -> map likely has no 0x2f
  entry (or is populated table-driven). 342 M1 presumably added map[0x2f]=Byte(id) via a <clinit>/map patch.
- Unresolved, each correctness-critical:
  (a) Does 1098 KEY_EXCHANGE_MAP have a 0x2f entry? If not, a map <clinit> population patch is required
      (add put(0x2f, Byte(id))) -> new patch, size/mechanism TBD, not in v9 scope.
  (b) What keyex-id Byte does 342 map[0x2f] hold (device-verified)? That id determines the SKE arm.
  (c) If id>=12 (as CKE EC ids are), SKE default must be repointed -> cave_ske (inline i32 edit @0x247a,
      size-neutral) BUT default is shared by all out-of-range ids -> safe only if EC is the sole out-of-range
      keyex in practice (needs confirmation).
  (d) 342 maps C027/C023/003C ALL to key 0x2f (one keyex) despite 003C being RSA and C023 ECDSA -- a 342
      simplification that is device-verified but semantically non-obvious; must confirm it holds for 1098.

## NEXT (resolve, don't guess)
Trace the 1098 KEY_EXCHANGE_MAP holder class <clinit> (getstatic classref ~0x5e15) to find its population
(literal puts or table-driven) and whether/what 0x2f maps to; cross-check against 342's device-verified
map-patch Byte value. THEN: SKE default (or arm) repoint for cave_ske, finalize, maxStack, validator.

## VERIFIED against stock 1098 binary (2026-12-26 08:20 UTC) — sharpens + corrects the above
- getKeyExchangeAlgorithm(int) in 1098 (SSLCipherSuites, STAT, returns java.lang.Byte) is a PLAIN lookup:
    enter_narrow; getstatic KEY_EXHANGE_MAP; iload_0; invokevirtual map.get (fixup 01ffff02);
    checkcast (fixup c2....); areturn.   No normalization, no switch in stock.
- getstatic MAP operands VERIFIED at the real keyex entry sites:
    TLS: 6d155e00 @0x5f15   SSL: 6d072100 @0x13e1   (field KEY_EXHANGE_MAP in SSLCipherSuites).
  -> keyex caves' getstatic MAP bytes are correct; normalization-cave mechanism is sound.
- CORRECTION to "keyex byte-final": the normalization cave is byte-final CODE, but the SCHEME is incomplete.
  MAP is keyed by SUITE int. Key 0x2f = suite 0x002F = TLS_RSA_WITH_AES_128_CBC_SHA (a REAL RSA suite).
  So stock MAP.get(0x2f) = RSA keyex Byte (or absent). Normalizing C027/C023/003C -> 0x2f therefore does NOT
  yield ECDHE unless SSLCipherSuites.<clinit> is patched so MAP[0x2f] = Byte(ECDHE_id).
- REQUIRED (not yet built): a SSLCipherSuites.<clinit> map-population patch (MAP.put(0x2f, Byte(ECDHE_id))),
  OR normalize to an unused key that already maps to the intended keyex. The chosen ECDHE_id drives SKE
  (@0x2477, ids 0..11, EC ids 0x0c..0x11 out-of-range->default) and CKE (@0x6fc3) dispatch.
- Open, needs 342 device-verified ground truth (requested from m2): the exact Byte value 342 stores for key
  0x2f, how 342 populates it (<clinit> edit?), and why 0x2f (=real suite 0x002F) was chosen as the target.
