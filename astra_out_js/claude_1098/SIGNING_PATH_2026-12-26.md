# 1098 Patched-`.cod` Signing / Staging Path — Offline Findings

Date: 2026-12-26. Worker: Claude 1098 background session (offline, read-only).
Scope target: `astra_out_js/claude_1098/crypto-10_1098_M1_patched.cod`
(size 85504, sha256 `be26487a26b0c5b91d772a1273c45d8d28cf8047ae1f7d2a59fd81548b27070e`;
stock `13a28e8902761cbe…`).

> **Bottom line (read first):** The 680-byte signature **cannot be regenerated
> offline** — it is 5 × RSA-1024/SHA-1 PKCS#1 v1.5 signatures over the
> code+data, made with **RIM's private keys**, whose signing servers are dead
> and whose keys are not in this repo or on the host. Dummy/forged signatures
> are **cryptographically verified and rejected** (device error `0x6f`). **Do
> not pursue offline re-sign.** The only viable 1098 path is the **same
> browser `/reentry` RAM-patch staging used for 342** — which patches the
> already-loaded (already-signature-verified) `crypto-10` code in RAM and never
> touches the `.cod` signature. The work needed is a 1098 variant of the 342
> stage pipeline, gated on 1098 device/exploit availability, **not** on signing.

---

## 1. Inventory of signing/verification tooling in repo + host

| Artifact | What it actually is | Can it sign our `.cod`? |
|---|---|---|
| `forge_cod_sig.py` | Appends 5 fake 136-byte blocks (`01 00` + `84 00` len + 4-byte keyId + **`os.urandom(128)`** sig) for keyIds RRT/ICR/RCR/RBB/0x33. Docstring asks "does the JVM verify the crypto, or just check key-ID presence?" | **No.** The random 128-byte values are not valid RSA signatures. Answer to its own question: the device **does** verify the crypto (see §2) and rejects dummies with `0x6f`. |
| `signing_keys_0x82.bin` | 102 bytes, binary, first bytes `1c 29 1c 2a`. Far too small to hold RSA-1024 private keys (a single 1024-bit CRT key is ~320+ B). Consistent with a developer **CSK/identity** blob (salt + client id), not RIM's signing key. *Metadata only — not dumped, not committed.* | **No.** Even the leaked developer CSKs only authenticate to RIM's (now-dead) servers; they are not the RRT/RCR/RBB private keys. |
| `crypto_signed_patched/net_rim_crypto-10.cod` | **Misleadingly named.** It is a *prior patched* crypto-10: 44 bytes differ from stock in the **data** region (`0x105b4..0x116f6`) but the trailing 680-byte signature is **byte-identical to stock** (same 5 sighashes). | **No — it proves the opposite.** An earlier patch was *not* re-signed; it just kept the stale stock signature, exactly like ours. No re-sign happened here. |
| `crypto_signed_patched/net_rim_crypto_signed_patched.cod` (898314 B) | Multi-sibling bundle of genuinely RIM-signed stock modules (not produced by us). | No — these are RIM-issued signatures, not reproducible offline. |
| `sigtest/` (SigTest.java/.class, out/sigtest-signed.cod) · `nvshack/` (build.sh, forge output) | `rapc` + JDK6 build harnesses; "signed" outputs are either RIM-signed stock or `forge_cod_sig.py` dummies. | No valid signer present. |
| `crypto_orig_sibs/net_rim_crypto-10.cod` | The pristine stock input (sha `13a28e89…`). | n/a (reference). |

**No tool in the repo or on the host can produce a valid RIM signature.** The
only "signing" script, `forge_cod_sig.py`, produces random bytes that fail
cryptographic verification.

---

## 2. Signature location/layout, and why offline regeneration is infeasible

### Layout (verified against the actual bytes of stock and patched `.cod`)
`net_rim_crypto-10.cod` = **44 header + 52996 code + 31784 data + 680 signature**
(total 85504). The 680-byte trailer is exactly **5 records of 136 bytes**:

```
[01 00] [84 00  (=132 LE = 4 keyId + 128 sig)] [4-byte keyId] [128-byte RSA-1024 signature]
```

| # | file offset | keyId (LE) | ASCII | authority |
|---|---|---|---|---|
| 0 | 84824 | `33 00 00 00` | `3`   | 0x33 bootstrap key |
| 1 | 84960 | `52 43 52 00` | `RCR` | RIM Crypto |
| 2 | 85096 | `52 42 42 00` | `RBB` | RIM Apps |
| 3 | 85232 | `52 43 49 00` | `RCI` | RIM (RCI) |
| 4 | 85368 | `52 52 54 00` | `RRT` | RIM Runtime |

Our patched `.cod` carries these **same stock signatures** over now-changed
code/data → every one of the 5 is now stale/invalid.

### Why it cannot be regenerated offline (definitive)
The on-device verifier was reverse-engineered from the firmware `.sfi`
(`bb9930-research/notes/session17-native-code-signing-verifier-in-sfi.md`):

- `Ce_CodeSigning_verify` (`FUN_4016A7A0`) maps each 4-byte keyId → a
  **hard-coded 128-byte RSA-1024 public key** baked into the OS
  (`0x404EB131..0x404EBA31`), then calls the real verify dispatch.
- `FUN_4021A5F0` performs **strict RSA-1024 PKCS#1 v1.5 + SHA-1**: recovers
  `m = sig^e mod n`, requires `00 01 FF…FF 00 ‖ DigestInfo(SHA-1) ‖ SHA1(module)`
  with ≥8 `FF`, exact separator/DigestInfo offsets, and the 20-byte hash must
  equal the hash of the signed region. `*out=1` only on full match (no
  Bleichenbacher/BERserk laxness).
- Signing therefore requires the corresponding **RIM private keys**. Per
  `session05-code-signing-wall.md`: those keys live only on RIM's signing
  servers (`…/Websigner/servlet/Runtime`), which are **offline/dead**; developer
  CSK/DB files (even leaked ones) only authenticate a client and **cannot
  produce** RRT/RCR/RBB signatures.
- Empirically confirmed on-device: unsigned/dummy-signed modules are rejected —
  `CMM: … no sig from 0x545252` → `missing RRT signature`, and dummy signatures
  return **`0x6f`** (per `TASKS_FOR_CLAUDE_RE4_1098_STAGING_2026-12-26.md`).

**Conclusion:** Offline re-sign is infeasible. The only ways to make a modified
`.cod` load *as a signed file* are (a) obtain RIM's private keys (dead end), or
(b) flip the native enforcement policy flag `ctx+0x64/ctx+0x6C` — a
boot-chain/root primitive (session17 §4), **not an offline operation** and not
in scope here.

---

## 3. Re-sign infeasible → use the 342-style RAM staging (recommended path)

342 M1 **never installed a re-signed `.cod`.** Per `src/tls_patch/README.md` and
`TASKS_FOR_CLAUDE_RE4_1098_STAGING_2026-12-26.md`, the 342 workflow stages
patches **in RAM** via the browser JS `/reentry` pipeline:

> scan page bases → baseline/encdec/snitrust/cipher patches → verify.

Because `crypto-10` is loaded from its **RIM-signed stock `.cod`** (signature
verified once at load) and the M1 bytes are then written into the **live RAM
copy** of the module code, the `.cod` signature is irrelevant to this path. Our
size-neutral patch set is ideal for it: code region length is unchanged, so
every M1 byte-patch is a fixed file-offset→RAM-offset write.

This is the path that matches what we already have (88/88 offline-validated
patch table) and requires **no signing at all**.

### Device facts still required to build the 1098 RAM-stage pipeline
1. **1098 device + re-entry/exploit availability** — the single hard blocker.
   342 has a working `/reentry` foothold; need confirmation an equivalent exists
   (or can be reached) on a 7.1.0.1098 device.
2. **Live `crypto-10` RAM base + page-scan markers for 1098** — the 342 stage JS
   finds module page bases by signature scan; 1098's stock code bytes differ, so
   the scan markers/anchors must be re-derived for 1098 `crypto-10`.
3. **File-offset → RAM-offset mapping for 1098 `crypto-10`** — confirm the COD
   code region loads contiguously so our manifest offsets
   (`tls1098_m1_patch_table_v13_FINAL.json`) translate directly to RAM writes.
   (Data-region literal patches need the same mapping; note our IDENTITY
   data-offset frame — see memory `crypto10-1098-data-offset-frame`.)
4. **Device-residual init** already catalogued in the READY report
   (`CLAUDE_1098_M1_READY_2026-12-26.md`): DigestFactory SHA-256 registration,
   null `getPublicKeyAlgorithm` cert path, handshake suite offers — these are
   staged the same way (RAM writes), not via signing.

---

## 4. Concrete next steps for Main (to unblock 1098 device staging)

1. **Abandon the re-sign track.** Do not run `forge_cod_sig.py` against the
   patched `.cod` — its output is cryptographically rejected (`0x6f`). The 680-B
   signature cannot be regenerated without RIM's private keys.
2. **Treat the patched `.cod` as a patch *source*, not an installable file.** Its
   value is the verified code/data byte deltas, not a loadable module. Keep
   `tls1098_m1_patch_table_v13_FINAL.json` as the authoritative RAM-write list.
3. **Port the 342 `/reentry` stage pipeline to 1098.** Starting from
   `src/tls_patch/web/dyn_server_v2.py` + `web/templates/stage_*.js`, produce a
   1098 variant: re-derive the `crypto-10` page-scan markers from the **stock
   1098** module bytes, and emit RAM writes from the v13 manifest offsets.
4. **Gate on the real blocker — a 1098 device foothold.** Confirm whether a
   1098 `/reentry`/exploit path exists (parallel RE4 staging work). Until a 1098
   device + foothold is available, staging cannot be tested; signing is **not**
   the blocker and needs no further offline effort.
5. **Verification once staged:** after RAM-patching live `crypto-10`, drive the
   existing M1 handshake test (C027/C023/003C with 002F fallback) exactly as on
   342; compare against the 342 known-good capture.

---

### Appendix — facts established this session (offline, read-only)
- Signature trailer parsed directly from bytes: 5 × 136 B, keyIds
  `0x33/RCR/RBB/RCI/RRT`, at file offsets 84824/84960/85096/85232/85368.
- Patched `.cod` sig region is byte-identical to stock (stale).
- `crypto_signed_patched/net_rim_crypto-10.cod` = prior data-only patch (44 B @
  `0x105b4..0x116f6`) with **unchanged** stock signature → confirms no prior
  offline re-sign ever occurred in this repo.
- `signing_keys_0x82.bin`: 102 B, `1c 29 1c 2a…` — developer-identity-sized, not
  RIM signing keys. Metadata only; not dumped/committed/exfiltrated.
- Verifier internals from `session17` (firmware `.sfi`): strict RSA-1024 PKCS#1
  v1.5 + SHA-1, hard-coded RIM public keys, policy-flag bypass is native/boot
  only.
