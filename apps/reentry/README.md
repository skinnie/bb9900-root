# Reentry — on-device `/reentry` server for BB 9900 (OS 7.1.0.342)

One-time install app that lets you re-apply the M1+M2 V12 TLS 1.2 patches **from the
phone itself** — no computer/server/Wi-Fi host needed after install.

## How it works

1. The app starts a localhost HTTP server on the phone (`127.0.0.1:8080`).
2. It embeds the same six V12 stage pages and the same state machine as
   `reentry/web/dyn_server_v2.py` (`scan → baseline → encdec → snitrust → cipher → verify`),
   substituting the scanned page bases into the templates at runtime.
3. It cannot launch the Browser programmatically: `net.rim.blackberry.api.browser.BrowserSession`
   is a protected API (`secureIndex != 255`), so an unsigned module that references it
   fails at launch with `attempts to access a secure API` (`VerifyError`). The app just
   shows the local URL; the user opens the BlackBerry Browser manually to
   `http://127.0.0.1:8080/reentry?force=1`.
4. Keep the Reentry app running (background) while the Browser is open. The stage pages
   run exactly as with the host kit; if the Browser closes a tab, open the plain URL
   `http://127.0.0.1:8080/reentry` (without `force=1`) again.
5. The verify stage on-device uses public HTTPS probes only
   (Google/GitHub/Cloudflare/Example/Wikipedia) — no local test servers are needed.
   Wi-Fi/data must be connected for the verify probes (and public probes can be slow;
   keep the screen awake).

## Build

Requirements: the local BB5 SDK + JDK8 + ProGuard paths used by `build.sh`
(`/media/skinnie/.../dev-toolchain`, `gmaps-bb/mgmaps142/sdk/bb5`), Python 3.

```sh
./apps/reentry/build.sh
# -> apps/reentry/out/reentry.cod  (prebuilt copy: apps/reentry/prebuilt/reentry.cod)
```

`gen_verify.py` creates the on-device public-probe verify stage; `gen_templates.py`
turns the current `reentry/web/templates/stage_*.js` into chunked Java string
classes so RAPC's per-class data limit is respected.

## Install (once, over USB)

The `.cod` is a 7-part bundle (reentry.cod + reentry-1..6.cod); **all** parts must be
loaded. Erase any older module first, then load the bundle in one command:

```sh
bjavaloader -s erase -f reentry || true
bjavaloader -s load apps/reentry/prebuilt/reentry.cod
```

(`bjavaloader` handles the zip bundle and all sub-CODs. The raw fallback
`python3 jl_load_cod.py apps/reentry/prebuilt/reentry.cod` also extracts/loads all
parts, but long 7-part transfers over the raw USB path have been flaky; erase first and
prefer bjavaloader for this app.) Reboot the phone after install/upgrade so the module
registers. The app is unsigned/userland; `RIM-COD-Module-Dependencies` is only
`net_rim_cldc` (no browser API dependency). After reboot, a **Reentry** icon appears
in the app list (can be moved to the home screen).

## Use after every reboot

1. Tap the **Reentry** icon. It starts the local server on `127.0.0.1:8080` and shows
   `Server running. Open Browser to: http://127.0.0.1:8080/reentry?force=1`.
2. Open the BlackBerry **Browser** (leave Reentry running in the background) and go to
   `http://127.0.0.1:8080/reentry?force=1`.
3. If the Browser closes the tab, open `http://127.0.0.1:8080/reentry` again (plain,
   without `force=1`; the app stays running and serves the next stage / done page).
4. When the page/status shows complete, HTTPS works until the Browser process is
   closed or the phone reboots; tap Reentry again next boot.

Note (2026-12-27): MIDlet-Version 1.0.4; sha256 of `prebuilt/reentry.cod`
`e1218f5e5f48aecf53791e866cfed5bb68b006156afd46fe3f64a6b8fa6bdbe1`.
v1.0.2 fixed local server binding (`socket://127.0.0.1:8080` was treated as a
cellular client socket -> `APN is not specified`); binding now uses
`socket://:8080;interface=wifi;deviceside=true` (local=Wi-Fi IP, e.g.
`192.168.1.68:8080`, not 127.0.0.1). v1.0.4 adds EventLogger `REENTRY:` beacon/
marker logging, a Copy URL button + on-screen instructions, public HTTPS scan
trigger for on-device use (closed localhost never loads the crypto module), and
moves the S292 kernel stub to `DBUF+0x12000` with a 1000-instruction limit
(fixes "S292 stub too big instructions=382" when scanned sections span 3 1MB
descriptors).

## Files

- `src/ReentryApp.java` — MIDlet/UiApplication + local HTTP server + state machine.
- `gen_verify.py` — on-device verify stage template.
- `gen_templates.py` — embeds `reentry/web/templates/stage_*.js` as Java chunks.
- `build.sh` — javac + ProGuard + rapc build.
- `prebuilt/reentry.cod` — built COD for convenience.
