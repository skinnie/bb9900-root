# 1098 M1 ECDHE-RSA/ECDSA Profile V8

**Date:** 2026-12-25
**Version:** 7.1.0.1098 — `net_rim_crypto-10`
**Author:** Claude (offline, read-only; no device, no `/tmp/opencode/web`, no staging)
**Status:** **NOT READY** — the fixup mechanism is now cracked with the *authoritative coddec tool* (not inference); EC + writer tokens are emit-ready; `cave_ske`/`clientKeyExchange` + SNI remain gated on two **data-section** patches (fixup-table growth, EC256R1 literal) whose exact bytes require a data-section round-trip. 4/6 cave handlers still emitted+validated.

New deliverables (mirrored to all 3 dirs):
- `opencode_work/claude_1098/fixup_resolve_1098.py` — runs the project's coddec build, parses the routine-fixup member tables, reports the DataBuffer I/O member indices and the emission mechanism.
- `opencode_work/claude_1098/c10_routine_fixup_members.json` — the authoritative member lists (routineFixups 70 / staticRoutineFixups 58 / virtualRoutineFixups 183).

---

## 1. Fixup-table mechanism — SOLVED authoritatively

I ran the project's compiled **coddec** on the canonical `crypto_orig_sibs/net_rim_crypto-10.cod` (not `crypto_signed_patched/`). It parses cleanly (exit 0, 57244 `REF_DUMP` refs). Verified COD format (from coddec source + the run):

- crypto-10 is **version6** → routine fixups use **AdvancedMemberRef = 8 bytes** (u16 classRef, nameId, typeList, advTypeList).
- Three routine-fixup tables, in read order: **routineFixups(70), staticRoutineFixups(58), virtualRoutineFixups(183)**.
- `FixupTableEntry` per member = its use-site list: non-aliased `u16 count + count×u16 offset`; aliased `varint byteLen + delta-coded varint offsets` (`readUnsignedShort1` = LEB128, 7 bits/byte, `0x80`=continue).

**`virtualRoutineFixups` (183 members)** holds every DataBuffer I/O method `cave_ske`/CKE need, at these member indices:

| method | virtual-fixup member indices |
|--------|------------------------------|
| `readByte` | 31 |
| `read` | 32, 92, 149, 171, 180 |
| `readFully` | 58, 91, 112, 147 |
| `write` | 52, 53, 77, 100, 105, 106, 174, 175, 179 |
| `writeByte` | 56 |
| `getAvailable` | 176 |

The native SKE DH arm (`0x25d0..`) reads **only** via `01ffff01`/`01ffff02` — there is **no** `_lib`/static read helper to reuse.

## 2. Emission mechanism — decided and grounded

| operation | encoding | relocatable? | status |
|-----------|----------|--------------|--------|
| output-stream writers | `invokestatic_lib` TLSNoCopyByteArrayOutputStream (mod0a) `writeShort=0x7112`, `writeByte=0x712c` | **yes** (real token) | ready (used in cave_ext) |
| EC object calls | `_lib` with V7 mod3/mod7 tokens (§3) | **yes** | ready |
| DataBuffer reads (SKE parse) | plain `invokevirtual 01ffff` | **no** — load-time fixup keyed by use-site offset | needs fixup registration |

**Reads are the only blocker for relocating the SKE parser.** The robust, device-safe fix is to **register the cave's read call-site offsets** by appending them to the relevant member's use-site list in `virtualRoutineFixups` (member 31 `readByte`, 58/91/112/147 `readFully`, 32/92/… `read`). The loader then patches the cave's `ffff` exactly as it does native sites — so the cave code keeps the native `01ffff<argc>` bytes and needs no selector value. (342's handlers avoided this because 342 worked from a *linked* image whose operands were already resolved, e.g. `0x0036`.)

## 3. EC call tokens (verified V7, reconfirmed against full .cod)
`new ECCryptoSystem` `b9 03 1e`; `ECCryptoSystem.<init>(String)` `06 03 82 2b 02`; `new ECKeyPair` `b9 03 21`; `ECKeyPair.<init>(ECCryptoSystem)` `06 03 80 2f 02`; `getECPrivateKey` `04 03 f9 2e 01`; `getECPublicKey` `04 03 e7 2e 01`; `new ECPublicKey` `b9 03 23`; `ECPublicKey.<init>(ECCryptoSystem,byte[])` `06 03 d6 34 03`; `getPublicKeyData(boolean)` `04 03 e8 31 02`; `checkcast/instanceof ECPublicKey` `c2/c0 03 23`; `ECDHKeyAgreement.generateSharedSecret` `08 07 2a a7 39`.

## 4. EC256R1 literal — confirmed absent (data patch required)
`strings crypto_orig_sibs/net_rim_crypto-10.cod` for `EC256R1`, `EC163K1`, `secp256r1`, `prime256v1` = **0 each**. crypto-10 has no curve-name string, so `ECCryptoSystem.<init>("EC256R1")` requires adding the literal to crypto-10's identifier/string pool (data patch) and using its `ldc` index. Cave uses symbolic `ldc @@EC256R1_LDC@@`. (342's stage added it at index `0x15c8`.)

## 5. Two data-section patches remain (the only thing between here and READY)
Both are offline-resolvable but require a **data-section round-trip** (parse → grow table/pool → re-emit → re-parse), because growing a table shifts every following structure and the mini-header offsets:
1. **Grow `virtualRoutineFixups`** to register `cave_ske`/CKE read sites under members 31/58/91/112/147/32/92 (`fixup_resolve_1098.py` gives the member indices and the entry encoding).
2. **Add the `EC256R1` identifier/string** to crypto-10's pool; record its `ldc` index.

With those two, `cave_ske` + `clientKeyExchange` assemble directly from §2–§3 (writers/EC are already relocatable; reads keep native `01ffff` once registered), then validate branch/stack/cave-fit. **Only then mark READY.**

## 6. SNI (cave_ext)
Same mechanism: the SNI hostname writer uses the relocatable `_lib` writers (ready), but obtaining the hostname at runtime is a DataBuffer/getter read → same fixup-registration requirement (register the cave's getter call-site). Not a separate blocker; resolved by step 5.1.

## 7. Carried forward (still valid, 33/33)
cave_ext 148 B @0x3f71; cave_keyex_tls/ssl 53 B; cave_ccs 25 B; inline `ishr 0x764a`; verifyCert bypass+cave `0x3f70`; clientHello splice `0x1f9a`→`0x3f71`; keyex key `0x2f`; EC ordinals 30/33/34/35/42; cke→WTLS cave `0xbe69`.

## 8. Device-dependent (unchanged)
scan bases/tokens; SHA256 classref runtime addrs; encdec explicit-IV offsets; snitrust/verify runtime sites. `@@P7@@`/`@@EC256R1_LDC@@` preserved.

**END**
