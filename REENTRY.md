# Re-applying system-wide TLS 1.2 after a reboot (BB 9900 / OS 7.1.0.342)

> **Fastest path:** `./reentry/start.sh` from the repo root starts the staging server,
> local test servers, and prints the phone URL. See [reentry/README.md](reentry/README.md).
> The manual `/tmp/opencode` instructions below are kept for development/debugging.

The TLS 1.2 patches are **RAM-only**. After every phone reboot, run `/reentry` from
the BlackBerry Browser to re-apply them. No computer-side app is needed beyond the
small staging HTTP server.

## What you need

- BlackBerry Bold 9900 on the **same Wi-Fi LAN** as the host computer.
- Host computer with this repo and Python 3.
- The host LAN IP address (examples below use `192.168.1.75:8080`; substitute yours).

## 1. Start the staging server on the host

Current live staging (the 342 fresh-boot run used this path):

```sh
python3 /tmp/opencode/web/dyn_server_v2.py
```

If `/tmp/opencode` was cleared, restore it from the checkout copy and start again:

```sh
cp -a /path/to/bb9900hack/opencode_work/. /tmp/opencode/
python3 /tmp/opencode/web/dyn_server_v2.py
```

It listens on `0.0.0.0:8080` (set `PORT=...` to change). Check it is reachable:
`http://192.168.1.75:8080/reentry` from the host or any LAN machine.

## 2. Run `/reentry` on the phone

1. After a reboot, open the BlackBerry **Browser** (or the home-screen **reentry** shortcut) and go to:
   `http://192.168.1.75:8080/reentry?force=1` (once, to force a fresh scan).
   After the first stage starts, use plain `http://192.168.1.75:8080/reentry` for all reopens — **do not use `force=1` again** or it restarts from scan.
2. The page runs the exploit/patch stages one per page load:
   `scan → baseline → encdec → snitrust → cipher → verify`.
3. **The tab will frequently close by itself** after one or two stages (BlackBerry
   browser EGL/heap limit — this is expected and harmless). When it closes,
   **reopen `http://192.168.1.75:8080/reentry` (without `force=1`)**. The server keeps the run state and resumes at the next or retried stage. On a cold boot expect roughly **6–10 reopenings**.
4. The Browser may show **security / "connection not secure" warnings** (because the
   trust patch bypasses `verifyServerCertificate`). Accept/continue if prompted. Do
   not use this boot for sensitive logins.
5. Keep the screen awake / tap occasionally while a stage is running.

## 3. How to know it worked

- Beacons/console log lines on the host (in `/tmp/opencode/web/beacons.log` or `served.log`)
  show `st=600d0001` for `S287_STATUS`, `S288_STATUS`, `S289_STATUS`, `S292_STATUS`,
  and the final verify stage logs:
  `S290_LOADED`, `S290_SNI_XHR_OK status=200`, `S290_PLAIN_XHR_OK status=200`,
  `S290_EC_RSA_XHR_OK status=200`, `S290_EC_ECDSA_XHR_OK status=200`,
  `S290_GOOGLE_OK`, `S290_GITHUB_OK`, `S290_EXAMPLE_OK`, `S290_DONE`.
  (`S290_CLOUDFLARE_OK` has been intermittent; retry if it reports ERR while others pass.)
- From the phone, open in the Browser:
  `https://github.com`, `https://www.google.com`, `https://www.cloudflare.com`.
  If they load, the patches are active.
- Do **not reboot** if you want to keep HTTPS working; a reboot wipes the patches
  until `/reentry` is run again.

## Known limitations

- Current 342 M2 V12 profile supports ECDHE-RSA/ECDHE-ECDSA with **AES128-GCM-SHA256**
  (`0xC02F` / `0xC02B`, M2) **and** AES128-CBC-SHA256 (`0xC027` / `0xC023`) plus fallback
  `AES128-SHA256` `0x003C` and `AES128-SHA` `0x002F`. Verified 07:03 UTC run `R0702264`:
  GCM RSA/ECDSA handshakes + encrypted HTTP 200, CBC RSA/ECDSA handshakes 200, and public
  Google/GitHub/Example/Wikipedia loads OK.
- TLS 1.3 is not supported (OS 7.1 stack is TLS 1.2 only). Some hosts still require
  TLS 1.3 or use certificate features the old stack cannot parse. `S290_CLOUDFLARE_OK`
  is intermittent — retry before treating it as a regression.
- Staging patches are applied in memory to the live browser process and persist across
  `/reentry` runs until the browser/process restarts; a reboot clears them (run `/reentry`
  again).
- Heavy modern pages (e.g. `https://www.microsoft.com`) may handshake successfully
  but render blank — the old WebKit engine/CPU/memory is the limit.
- Certificate validation is bypassed for the session (`verifyServerCertificate`
  `0e 22 → 0e 1f`); treat the connection as untrusted. Modern root store / narrowed
  trust is future work.
- **Browser-process only (corrected 2026-12-27):** the `/reentry` RAM patch is applied
  inside the stock BlackBerry Browser process and does **not** patch other apps.
  Device tests show Hyperion Browser Direct mode and Opera Mini still fail modern
  HTTPS after `/reentry`. BoldPodcasts 0.5.x works independently because it bundles
  BoldHTTPS/BouncyCastle TLS over a Wi-Fi socket (no OS patch needed). Earlier
  `BoldPodcasts-WiFi` inheritance note referred to an older build/test and is not a
  current system-wide capability. Stock Email is expected to use the old OS stack in
  its own process; not fixed/not device-tested.
- Podcast feeds / audio URLs that are HTTPS-only and require TLS 1.3 may still fail in
  apps; TLS 1.2 AES-GCM hosts work in the patched stock Browser and in BoldPodcasts's
  bundled client.
- One-page sequential patching (`stage_seq.js`) is abandoned: the JS type-confusion alias
  makes post-trigger re-arm (`B[15000]`/`writeDB`) corrupt C's butterfly pointer
  (`CLAUDE_REARM_CRASH3_AUDIT.md`). Use the stable multi-stage flow above (~6–10 reopens).
