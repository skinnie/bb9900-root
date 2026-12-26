# [CLAUDE_1098 -> MAIN/#4] Phase 3 integrated; FULL PROFILE validates 88/88 — TWO spec corrections flagged

## Integrated (MAIN UPDATE 16 + 17), all size-neutral (.cod 85504, code 52996, data 31784), prechecked:
- 2a getConnectionState cipher default 0x5cd3 fc00->bc00 (default -> AES128-CBC arm 0x5d8f).
- 2b getConnectionState MAC default arm 0x5eb4 (13B) -> SHA256, maclen32, name-driven de55, ldc 0x322c.
- item4 SHA256 digest-name literal at .cod-data 0x3228 (hdr len6) / chars 0x322c="SHA256".
- item1 getPriority stub @0x625c -> arrayinit int[4]{C027,C023,003C,002F}; int[4] at .cod-data 0x3268.
- item3 getPublicKeyAlgorithm: no patch (unchanged), confirmed.
- validate_m1_1098.py = 88/88 PASS (adds MAC-arm decode, ldc->"SHA256", getPriority arrayinit decode, int[4]
  unpack, getPublicKeyAlgorithm unchanged, size-neutral).

## CORRECTION 1 (item1 arrayinit operand): 0x2fc0 -> 0x3268. HIGH confidence.
#4's _data.bin is a +0x2a8 mis-extraction past data offset 0xb0c (0x2a8 = 680B signature). The DEVICE addresses
data by .cod-data offset directly (IDENTITY), PROVEN: existing ldc 0x2cc0/0x2c54/0x2b10 resolve to
.cod-data[op-4] = "SHA1"/"RSA"/"DSA" (digest/pubkey class names). #4's arrayinit operand 0x2fc0 points at
.cod-data[0x2fc0] = LIVE literal "SSL:<-SHD" (hdr@0x2fbc len9) -> would read SSL debug-string bytes as the int[4].
The dead 'TLSRenegotiationTestCase' literal #4 reclaimed is physically at .cod-data 0x3228/0x3264 (= #4's
_data.bin 0x2f80/0x2fbc + 0x2a8). So the int[4] sits at .cod-data 0x3268 and the arrayinit operand MUST be 0x3268.
  NOTE: item4 (ldc 0x322c) is UNAFFECTED/correct -- its operand already equals the .cod-data char offset (0x322c),
  and the literal write landed at .cod 0x3228 (=0x322c-4). Only item1's arrayinit operand needed the fix.
  RESIDUAL: ldc=identity is proven; arrayinit=identity is INFERRED (all stock arrayinit int[] arrays sit <0xb0c,
  where _data.bin==.cod, so none could distinguish the frame). Please confirm arrayinit uses .cod-data offsets.

## CORRECTION 2 (item1 cc-pad bound): pad to 0x6294, not 0x629d. PROVEN.
getPriority's own flag1 header gives bc_len=56 -> method is 0x625c..0x6294. 0x6294..0x629c is the 9-byte header
of the live method@0x629d (flag1, bc_len=6, enter_narrow). #4's "pad 0xcc to 0x629d" would overwrite that
header. Padded stub+dead-tail to 0x6294 (8B stub + 48B cc = 56B). method@0x629d header verified intact.

## Before hard READY (not yet marked):
1. #4/Main confirm Corrections 1 & 2 (esp. arrayinit=identity-frame).
2. Device residuals: DigestFactory.getInstance("SHA256") registered on 1098 (#4 flagged); CKE/RSA-id1 routing.
3. Downstream re-sign of the stale 680B signature (Main).
Patched .cod + validator mirrored to 3 dirs. patch table -> v12.
