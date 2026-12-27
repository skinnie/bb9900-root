# M2 V12 — GCM zero-length MAC-key PRF fix (device PASS)

Date: 2026-12-27. Device run: 06:53–07:03 UTC, BB 9900 OS 7.1.0.342.

## Root cause (why V9–V11 failed GCM after CKE)
Device capture (06:25, V11): after ClientKeyExchange the client sent only a plaintext
`close_notify` alert — no CCS record and no diagnostic 5-byte marker. The failure was
therefore inside `SSLHandshakeProtocol.updateConnectionState` (@0x4891), before the CCS
record is written.

Static trace of 342:
1. `updateConnectionState` calls `TLSHandshakeProtocol.generateKeyMaterial` (@0x851e).
2. For GCM the connection state has `MACLength = 0` (slot 9, set by the GCM MAC block @0x7051).
3. `generateKeyMaterial` derives client/server MAC keys with
   `TLSPRF.getBytes(state.getMACLength())` (@0x856e..0x8575 and 0x8581..0x8588).
4. `TLSPRF.getBytes(int)` (@0x8885) -> `xorBytes(byte[])` (0x88fd) -> `xorBytes(byte[],0,len)`
   (0x891c) -> `TLSP_hash.xorBytes(byte[],int,int)` (@0x8a8d) [or `getBytes(byte[],int,int)`
   @0x8a2c via ref 0300/0400].
5. `TLSP_hash.xorBytes`/`getBytes` used `ifle` (len <= 0) and threw
   `IllegalArgumentException` for a zero-length request. `getBytes(0)` therefore aborted
   GCM key derivation with an exception -> close_notify before CCS.

CBC never hit this because its MACLength is 32 (SHA-256).

## Fix (V12, 2 bytes)
Change the length guards in `TLSP_hash` from `ifle` to `iflt` (0x9e -> 0x9c):
- `0x8a31` in `TLSP_hash.getBytes(byte[],int,int)` (guard target 0x8a3d unchanged)
- `0x8a92` in `TLSP_hash.xorBytes(byte[],int,int)` (guard target 0x8a9e unchanged)

`len < 0` still throws; `len == 0` returns an empty `byte[0]`; every `len > 0` path is
byte-for-byte unchanged, so CBC PRF output is unchanged.

`generateKeyMaterial` then builds `HMACKey(byte[0])` (HMACKey/HMACKeyData explicitly
accept zero-length keys; see `SoftwareHMACCryptoToken$HMACKeyData` len==0 branch) and
`updateHashInConnection` handles GCM's null MAC algorithm with `NullMAC`; the GCM
conn-state caves install the raw `AESEncryptorEngine(key)` and 4-byte implicit IV.

## V12 artifacts
- Candidate: `astra_out_js/claude_m2/code_candidate_v12.bin`
  sha256 `595b0a7a751328d982848f9608a2aec6b4671222620510fcaeae6ea169b191eb` (34 patches).
  Diff vs V11 candidate `23e612e1…`: only `0x8a31: 9e->9c`, `0x8a92: 9e->9c`.
- Builder: `astra_out_js/claude_m2/m2_build_v12.py`
  -> manifest `m2_candidate_v12_manifest.json`.
- Validator: `astra_out_js/claude_m2/m2_validate_v12.py` — ALL V12 CHECKS PASSED
  (reproducible emit, guard bytes/branch targets, template segments, writer/read oracles).
- Template (repo): `astra_out_js/claude_m2/stage_cipher_v12_stageB.js`
  sha256 `b4620d75955829852ff2d41308609d5b63c888cf76be0250033c313ab5cbfa56`.
  Adds M2_SEGS:
  - `P8B+0xbc1` (`0x8a31`) = `9c`
  - `P8B+0xc22` (`0x8a92`) = `9c`
  - `P8B+0x6fe` (`0x856e`) = `4644de2403858802` (idempotent restore of original MAC PRF call)
  - `P8B+0x711` (`0x8581`) = `4643de2403858802` (idempotent restore)
  plus checkBytes for `0x8a31/0x8a92` == 0x9c. Stub 356 instructions <= 360.

### Note on stale in-memory patches
The exploit patches the live browser process; patched code pages persist across
`/reentry` runs until the process/browser restarts. An intermediate V12a test template
unconditionally replaced the `generateKeyMaterial` MAC-key PRF calls with `byte[0]`
(breaking CBC MAC keys). When V12b stopped writing those two sites, the stale V12a
bytes remained in RAM and CBC probes still failed. V12c/V12 adds explicit restore
segments for `0x856e/0x8581` so the final template is idempotent regardless of prior
runs; no reboot was needed.

## Device results (V12 final, 07:03 UTC run)
- `S290_GCM_RSA_XHR_OK status=200`, `S290_GCM_ECDSA_XHR_OK status=200`
  (8468/8469 capture: CKE -> CCS -> 40-byte GCM Finished -> server CCS+Finished ->
  encrypted HTTP request/response -> encrypted close_notify both ways).
- `S290_EC_RSA_XHR_OK status=200`, `S290_EC_ECDSA_XHR_OK status=200`
  (CBC 8464/8465 restored; proxy8464 shows full CBC handshake + HTTP 200).
- Public: `GOOGLE_OK`, `GITHUB_OK`, `EXAMPLE_OK`, `WIKI_OK`; `CLOUDFLARE_ERR`.
  Correction: the Cloudflare favicon probe has been ERR in 7 of 8 verify runs
  (23:41, 23:54, 00:06, 06:04, 06:25, 06:56, 07:03 UTC; OK only once at 06:53 UTC).
  It is NOT a V12 regression; the probe failure cause is unresolved/separate.
- `ecgcm_8466/8467` logs: `TLS_OK ECDHE-*AES128-GCM-SHA256` + `REQ /gcmrsa` / `/gcmecdsa`.
- `ecgcm_9464/8465` logs: `TLS_OK ECDHE-*AES128-SHA256` + `REQ /plain`.

## Remaining / next
- Persistence/one-tap `/reentry` after reboot and system-wide (email/Java) coverage.
- 1098 profile remains blocked on 1098 device/foothold.
- Optional: confirm Cloudflare favicon probe; not blocking (broad public HTTPS works).
