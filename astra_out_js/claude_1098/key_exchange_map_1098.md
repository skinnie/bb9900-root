# Stock 1098 SSLCipherSuites.KEY_EXHANGE_MAP — full dump (VERIFIED from code.bin)

Built in SSLCipherSuites.<clinit>: new IntHashtable; then 22 inline puts, each:
  getstatic MAP (6d072100); push suiteKey; new Byte; dup; push keyexId; Byte.<init>; put; pop.
Puts at 0x18b9..0x1a7e (code.bin). Keys are SUITE ids; values are keyex-ids (0..11).

  suiteKey -> keyexId
  0x00->0  0x01->1  0x02->1  0x04->1  0x05->1  0x09->1  0x0a->1     (id1 = RSA)
  0x03->2  0x08->2                                                   (id2)
  0x0c->3  0x0d->3                                                   (id3 = DH)
  0x0f->4  0x10->4                                                   (id4)
  0x11->7                                                            (id7)
  0x15->8  0x16->8   0x14->9                                         (id8,9 = DHE)
  0x18->5  0x1a->5   0x1b->5                                         (id5 = anon DH)
  0x17->11 0x19->11                                                  (id11 = anon)

## HARD FACTS
- Highest key = 0x1b. **NO key 0x2f.** MAP.get(0x2f) -> null on stock 1098.
- Values (keyex-ids 0..11) directly index the SKE tableswitch @0x2477 (VERIFIED: id2->0x24a2 RSA arm,
  id5->0x25d0 DH arm). So the SKE switch IS keyed by these map values.
- NO EC/ECDHE keyex-id exists in the stock map (ids are RSA/DH/DHE/anon only).

## CONSEQUENCE (reframes the keyex blocker; contradicts "0x2f pre-exists on 342")
- The M1 scheme "normalize EC suites -> 0x2f -> MAP.get(0x2f)" returns NULL on stock 1098 -> getKeyExchangeAlgorithm
  returns null -> EC handshake fails. The keyex normalization caves are byte-correct CODE but the SCHEME is
  non-functional without ALSO adding a map entry for the normalized key.
- m2's 342 scan (no `24 2f` bipush) + this 1098 dump (inline puts, no 0x2f) => 342 almost certainly ALSO lacks
  key 0x2f. So either the 342 M1 has an unfound map/<clinit> edit, or the 0x2f mechanism is misunderstood.
- There is no ECDHE keyex-id in 0..11 to reuse directly; real ECDHE needs a NEW keyex-id with its own SKE arm
  (->cave_ske) and CKE arm (->cave_cke), plus a map entry suiteKey->Byte(newId) for each EC suite (C027/C023/003C).

## MUST RESOLVE before keyex can be trusted (do NOT mark keyex done)
1. Re-examine the 342 M1: is there a map-population / <clinit> edit (how key 0x2f gets a value), or does 342
   normalize to a DIFFERENT key that IS in the stock map? Get the exact 342 mechanism, not the inferred one.
2. Decide the EC keyex-id: a new id (requires SKE/CKE arm additions, likely size growth -> STOP + byte proof) OR
   reuse a dead in-range id (0,10 ->0x2894; or 1,3,4 ->0x2496) by repointing its SKE arm to cave_ske + its CKE
   routing to cave_cke, and add map entries for C027/C023/003C -> that id (map-population patch, size TBD).

## CORRECTION (MAIN UPDATE 10, VERIFIED): there are TWO KEY_EXHANGE_MAPs
The dump above is the SSL30 SSLCipherSuites map (getstatic 6d072100, direct-Byte puts). There is a SECOND map:
TLS10 TLSCipherSuites.KEY_EXHANGE_MAP (getstatic 6d155e00, clinit ~0x642d, FIXUP-form puts b9ffff/06ffffff02/
01ffff03). The TLS10 map is RICHER (45 entries, keys up to 0x5a) and MATCHES 342:
  - HAS 0x2f -> id 1, and the EC entries 0x48/49/4a->12, 0x56/57/58->16, 0x59/5a->17 (plus 0x30..0x3a block).
  - distinct keyex-ids: 0,1,2,3,4,5,6,7,8,9,11,12,16,17.
  - HAS 0x01 -> id 1.
SSL30 map: 22 entries, keys 0x00..0x1b only; NO 0x2f, NO EC ids; HAS 0x01 -> id 1.

CONSEQUENCE: key 0x01 -> Byte(1) exists in BOTH maps -> normalizing to 0x01 is correct and UNIFORM across the
TLS and SSL getKeyExchangeAlgorithm paths, with no map-population patch. (0x2f would work only on the TLS path.)
So the keyex caves keep key 0x01 for both variants. Earlier "1098 lacks 0x2f" was true only for the SSL30 map.
