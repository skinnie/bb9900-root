# Re-applying system-wide TLS 1.2 after a reboot (BB 9900 / OS 7.1.0.342)

The TLS 1.2 patches are **RAM-only**. After every phone reboot, run `/reentry` from
the BlackBerry Browser to re-apply them. No computer-side app is needed beyond the
small staging HTTP server.

## What you need

- BlackBerry Bold 9900 on the **same Wi-Fi LAN** as the host computer.
- Host computer with this repo and Python 3.
- The host LAN IP address (examples below use `192.168.1.75:8080`; substitute yours).

## 1. Start the staging server on the host

```sh
cd /path/to/bb9900hack
WEB_ROOT="$PWD/staging_web" python3 staging_web/dyn_server_v2.py
```

It listens on `0.0.0.0:8080` (set `PORT=...` to change). Check it is reachable:
`http://192.168.1.75:8080/reentry` from the host or any LAN machine.

## 2. Run `/reentry` on the phone

1. Open the BlackBerry **Browser** (or the home-screen **reentry** shortcut) and go to:
   `http://192.168.1.75:8080/reentry`
2. The page runs the exploit/patch stages one per page load:
   `scan → baseline → encdec → snitrust → cipher → verify`.
3. **The tab will frequently close by itself** after one or two stages (BlackBerry
   browser EGL/heap limit — this is expected and harmless). When it closes,
   **reopen the same URL**. The server keeps the run state and resumes at the next or
   retried stage. On a cold boot expect roughly **6–10 reopenings**.
4. The Browser may show **security / "connection not secure" warnings** (because the
   trust patch bypasses `verifyServerCertificate`). Accept/continue if prompted. Do
   not use this boot for sensitive logins.
5. Keep the screen awake / tap occasionally while a stage is running.

## 3. How to know it worked

- Beacons/console log lines on the host (in `staging_web/beacons.log` or `served.log`)
  show `st=600d0001` for `S287_STATUS`, `S288_STATUS`, `S289_STATUS`, `S292_STATUS`,
  and the final verify stage logs:
  `S290_LOADED`, `S290_SNI_XHR_OK status=200`, `S290_PLAIN_XHR_OK status=200`,
  `S290_CLOUDFLARE_OK`, `S290_GOOGLE_OK`, `S290_GITHUB_OK`, `S290_DONE`.
- From the phone, open in the Browser:
  `https://github.com`, `https://www.google.com`, `https://www.cloudflare.com`.
  If they load, the patches are active.
- Do **not reboot** if you want to keep HTTPS working; a reboot wipes the patches
  until `/reentry` is run again.

## Known limitations

- Only RSA key exchange + CBC suites are supported right now (`AES128-SHA` `0x002F`
  and `AES128-SHA256` `0x003C`). Hosts requiring ECDHE/ECDSA, AES-GCM or TLS 1.3
  (e.g. `https://www.wikipedia.org`) still fail.
- Heavy modern pages (e.g. `https://www.microsoft.com`) may handshake successfully
  but render blank — the old WebKit engine/CPU/memory is the limit.
- Certificate validation is bypassed for the session (`verifyServerCertificate`
  `0e 22 → 0e 1f`); treat the connection as untrusted. Modern root store / narrowed
  trust is future work.
- Apps using the system Java ME `Connector.open("https://...")` / `HttpConnection`
  path inherit the patches (checked with BoldPodcasts-WiFi and a local TLS 1.2
  `AES128-SHA256` self-signed RSS feed). Apps bundling their own TLS stack
  (BouncyCastle/miniTLS/OpenSSL) are unaffected. Stock Email uses the system path
  per static audit but is not device-tested.
- Podcast feeds / audio URLs that are HTTPS-only and require ECDHE/GCM/TLS 1.3 will
  still fail in podcast apps; use your NAS MP3 fallback (or the optional Bold
  Podcasts `bridge.py` HTTP relay) until those suites are added.
- One-page sequential patching (`stage_seq.js`) is abandoned: the JS type-confusion alias
  makes post-trigger re-arm (`B[15000]`/`writeDB`) corrupt C's butterfly pointer
  (`CLAUDE_REARM_CRASH3_AUDIT.md`). Use the stable multi-stage flow above (~6–10 reopens).
