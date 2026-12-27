# Reentry — on-device `/reentry` server for BB 9900 (OS 7.1.0.342)

One-time install app that lets you re-apply the M1+M2 V12 TLS 1.2 patches **from the
phone itself** — no computer/server/Wi-Fi host needed after install.

## How it works

1. The app starts a localhost HTTP server on the phone (`127.0.0.1:8080`).
2. It embeds the same six V12 stage pages and the same state machine as
   `reentry/web/dyn_server_v2.py` (`scan → baseline → encdec → snitrust → cipher → verify`),
   substituting the scanned page bases into the templates at runtime.
3. It opens the BlackBerry Browser at `http://127.0.0.1:8080/reentry?force=1`.
4. The stage pages run exactly as with the host kit; if the Browser closes a tab,
   reopen the Reentry app (it opens plain `/reentry` if the server is already running)
   or bookmark `http://127.0.0.1:8080/reentry`.
5. The verify stage on-device uses public HTTPS probes only
   (Google/GitHub/Cloudflare/Example/Wikipedia) — no local test servers are needed.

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

Use the project JavaLoader tooling (e.g. `python3 jl_load_cod.py apps/reentry/prebuilt/reentry.cod`)
or any `JavaLoader -u load reentry.cod`. The app is unsigned/userland; it only needs
normal MIDlet permissions (local sockets + browser launch). After install, an
**Reentry** icon appears in the app list (can be moved to the home screen).

## Use after every reboot

1. Tap the **Reentry** icon.
2. It starts the local server and opens the Browser to the stage chain.
3. If the Browser closes the tab, tap Reentry again or open
   `http://127.0.0.1:8080/reentry` (plain, without `force=1`).
4. When the page/status shows complete, HTTPS works until the Browser process is
   closed or the phone reboots; tap Reentry again next boot.

## Files

- `src/ReentryApp.java` — MIDlet/UiApplication + local HTTP server + state machine.
- `gen_verify.py` — on-device verify stage template.
- `gen_templates.py` — embeds `reentry/web/templates/stage_*.js` as Java chunks.
- `build.sh` — javac + ProGuard + rapc build.
- `prebuilt/reentry.cod` — built COD for convenience.
