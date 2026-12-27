# Persistence & easy-patching roadmap (BB 9900, final aim 1098)

Date: 2026-12-27. Scope: options to keep the TLS 1.2 patch active without a host
computer, and the long-term "patched OS" direction.

Priority order set by user:
1. **Patched OS** (final aim: 1098 build).
2. **Easy patching, ideally on-device only** (no computer/relay).
3. Only if both fail: other directions (e.g., host relay/proxy, custom browser/app
   TLS library — see `docs/NEW_BROWSER_REQUISITES_BBOS71.md`).

---

## 1. Patched OS / persistent system patches — status: BLOCKED by verified gates

### Live 2026-12-27 re-challenge result (342): hardware secure flag ON, software flags already 0
A read-only browser/kernel diagnostic (temporary in `stage_scan.js`, restored after) read the
live JVM context on the 342 phone (`ctx = [0x47800390] = 0x47800398`):

```
S286_DIAG ... gctx=0x47800398 w70=0x00001201 w74=0x000000a9 b78=0x00000000 b79=0x00000000
```

- `ctx+0x70 = 1` -> hardware secure flag is ON.
- `ctx+0x78 = 0` and `ctx+0x79 = 0` -> the hashed DEV/APP software secure properties are **already off**.
- `ctx+0x74 = 169` -> outside the BORK gate range 1..99, so BORK is denied
  (USB JavaLoader opcode 0x9A returned `0x71` for `Uptime`/`VM Stats`/`HELP`/`Secure Device Mode Off`;
  volume D,U,D,U,D + BORKV did nothing on the home screen or inside the Java Reentry app).
- `secure = (ctx+0x70 != 0) ? 1 : (ctx+0x78 != 0)` is therefore 1 **solely because of ctx+0x70**.
  Property `0x32` is the tick/time offset (`ctx+0x198`), not the signing gate; clearing/corrupting
  property or BORK software toggles cannot disable signing enforcement on this device.
- The ctx global is readable from browser-process kernel context (the earlier 286 reboot was the
  first unguarded/direct diag, not the VATOP-guarded read). Writing `ctx+0x70=0` in RAM is possible
  for one boot, but resets at reboot unless the source of the hardware-info byte can be changed.

Details: `astra_out_js/PERSISTENCE_RECHALLENGE_2026-12-27.md`.

What "patched OS" would require and what has already been proven on hardware:

| Approach | Finding | Status |
|---|---|---|
| Flash a modified native OS image (SFI/OSBL) with TLS/signing patches | BootROM/boot-chain SFI integrity check rejects modified SFI even when all flash CRCs verify exactly. 5.1.0.276 test (code patch to `validate_code`, `hash_verify_loop`, `Ce_CodeSigning_verify`, secure-API gate) -> red LED, device stays in `0fca:0001`. LDR writes via `mode=2`/FD/C0 are verified, so the rejection is the boot verifier. | **Dead** unless BootROM/boot-chain verification is bypassed |
| Replace/patch `net_rim_crypto-10.cod` in flash with a modified copy | Native JVM `module_loader_with_verify` re-hashes/re-verifies COD signatures on **every load including boot**, not only at install; stale signature -> hash failure; forged/dummy signatures rejected (`0x6f`); no persistent "verified" flag in flash. | **Dead** without valid RIM private keys or native verifier patch |
| Patch native verifier in RAM at boot | Could only be done post-boot from an exploit; not persistent. | Same as RAM staging |
| Unsigned/system auto-start COD | RRT/AppManager signature gate requires valid `RRT` (0x545252) signature; dummy sigs rejected `0x6f`; `BP3.cod` in `/store/applications` not auto-loaded. Auto-start selector reads module metadata only (no data-driven URL/path). | **Blocked** |
| NVS property `0x32` ("JVM secure") | On this 9900 build tag `0x32` is a clock/time offset, and code-signing policy is hardware-fused (`ctx+0x70`); NVS edit does not disable signing policy. | **Dead end** |
| Persistent `/store` `/system` files | `/store` writes and NVS tag 8 writes persist across reboot (verified). `/system` (mmc2) writable via mount alias; `/store` access requires USB mass storage disconnected. Files persist, but they cannot make the JVM skip COD signature checks. | Storage control available; not enough alone for OS patch |
| Patch BootROM parser flaw (2014 PSIRT / SignedFileImage count/length bug) | Historically suggested (zeroing SFI hash-count fields / signature metadata). `autoloader_patched_v9/v10/v11_opencode.exe` experiments exist but are unproven / previous patched-SFI flashed attempts were rejected at boot. Requires BootROM reverse engineering; risky. | **Research-only; unproven** |

**Implication for 1098:** the 1098 SFI has the same layout/gates
(`tls1098_layout_report*.json`, `CONCLUSIONS_2026-12-18.md`); a 1098 patched OS
faces the same BootROM/SFI verification and COD re-verification. No offline re-sign
is possible (RIM keys dead). Do **not** flash 1098 until there is a validated
BootROM/boot-chain bypass and a recovery path.

**Only theoretical paths to a patched OS:**
1. Find/exploit a BootROM or OSBL verification flaw (2014 PSIRT-style count/length
   parser bug) to accept an unsigned/modified SFI; then patch verifier + module
   loader in SFI.
2. Keep the stock signed OS and persist a kernel/rootkit from a pre-boot/loader
   stage that intercepts module loading or patches RAM before JVM verifies/loads
   modules (requires loader-stage code exec before OS, currently unavailable).
3. Obtain RIM signing keys (not available).

Until one of those lands, **RAM staging + one-tap re-entry remains the only
working route on 342**.

---

## 2. Easy patching, ideally on-device only — ACTIVE WORKSTREAM

### 2a. Host `/reentry` kit (done, device-verified)
- `reentry/start.sh` starts local staging + test servers, prints phone URL.
- Fresh-boot run `R0823061` (08:27 UTC) passed all probes (GCM RSA/ECDSA,
  CBC RSA/ECDSA, public Google/GitHub/Example/Wiki).
- Requires a computer on the same Wi-Fi per boot.

### 2b. On-device `/reentry` app — prototype built (`apps/reentry/`)
Goal: no computer needed at all. After a one-time install of the app, each boot:
open the app -> it starts a localhost HTTP server on the phone, embeds the six
V12 stage templates (same token substitution + state machine as
`reentry/web/dyn_server_v2.py`), and opens the phone Browser to
`http://127.0.0.1:8080/reentry?force=1`.

Design:
- Java ME `UiApplication` (`apps/reentry/src/ReentryApp.java`), built with the
  existing BB5 SDK/rapc toolchain (`apps/reentry/build.sh`).
- Local server via `ServerSocketConnection` bound to `127.0.0.1:8080` (fallback
  any interface). Handles `/reentry*`, `/b` beacons, `/wait`, `/stage.js`.
- Templates embedded as generated chunk classes (`gen_templates.py`) to stay
  under RAPC per-class data limits; host IP rewritten to `127.0.0.1`.
- On-device verify page (`gen_verify.py`) uses public HTTPS probes only
  (Google/GitHub/Cloudflare/Example/Wikipedia), since no local TLS test servers
  run on the phone. Early-stage internal probes to 8443/8445/8464-8469 fail
  fast on closed localhost ports and do not block stage transitions.
- Build output: `apps/reentry/prebuilt/reentry.cod` (unsigned app COD, install
  with JavaLoader/bjavaloader; copy `apps/reentry/out/reentry.cod`).
- Device test needed: install via USB, tap the app, open Browser manually to
  `http://127.0.0.1:8080/reentry?force=1`, confirm the stage chain completes on a fresh boot.
- Secure-API note (2026-12-27): `net.rim.blackberry.api.browser.BrowserSession` has
  `secureIndex != 255`; static references are rejected by the linker for unsigned modules
  (`attempts to access a secure API`, VerifyError; device log confirmed). The app therefore
  no longer references/launches Browser; it only displays the local URL for manual opening.
- Install note: the app is a 7-part COD bundle; use `bjavaloader -s erase -f reentry`
  then `bjavaloader -s load apps/reentry/prebuilt/reentry.cod` (raw `jl_load_cod.py` loads
  all parts too but was flaky on long transfers).
- Open risks: background execution while Browser is foreground; `ServerSocketConnection`
  binding on 127.0.0.1; browser reaching loopback HTTP; unsigned app API access limits.

---

## 3. Fallback directions (only if 1 and 2 fail)
- Host relay/proxy (works now but violates "no proxy / on-device").
- Custom browser / app-embedded TLS stack: see `docs/NEW_BROWSER_REQUISITES_BBOS71.md`.
- App-level TLS library (BouncyCastle/TLS 1.2/1.3 in app COD) for apps that bundle it.

---

## 4. Immediate next steps
1. Keep the verified 342 PC `/reentry` kit as the daily path. The RAM patch is
   stock-Browser-process-only; BoldPodcasts works via its own bundled BoldHTTPS;
   other apps need app-local TLS or an OS-wide solution.
2. Optional: polish/use the on-device `apps/reentry` app (v1.0.4 exists) to avoid
   needing the PC per boot on 342.
3. 1098: bring up a spare/test 9900 on stock 1098 with a verified restore path;
   offline M1+M2 COD, staging payload and exploit constants are ready, but no
   1098 device foothold/staging run has been completed. Do not flash the only
   working 342 phone.
4. Keep the patched-OS/root workstream research-only: audit BootROM/SFI verifier
   for the 2014 parser flaw only if pursuing zero-touch persistence; do not flash
   1098 until a recovery-safe bypass exists.
