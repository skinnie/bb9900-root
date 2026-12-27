# Easy `/reentry` kit — BB 9900 (OS 7.1.0.342) TLS 1.2

This folder lets you apply the in-RAM TLS 1.2 (ECDHE + AES-GCM + AES-CBC) patches to a
**BlackBerry Bold 9900 running OS 7.1.0.342** from your BlackBerry Browser. No app
install on the phone, no USB cable, no flashing.

> **Status / expectations**
> - Verified on **BB 9900, OS 7.1.0.342** only. Other OS builds (e.g. 1098) are not
>   verified yet.
> - The patches live in **RAM only**. A reboot or browser-process restart clears them;
>   run `/reentry` again (about 6–10 page reopenings on a cold boot).
> - Certificate verification is bypassed during the patch session. Treat the
>   connection as untrusted; do not do sensitive logins during the session.
> - The old BlackBerry WebKit browser may still struggle with very heavy modern pages
>   (GitHub etc.); the TLS 1.2 handshake and transport work.

## Requirements

- A computer on the **same Wi-Fi / LAN** as the phone, with:
  - **Linux, macOS or Windows 10/11**
  - `python3` (3.8+; standard library + Tkinter for the GUI)
  - `openssl` command-line tool (used once to generate local test certificates;
    on Windows the OpenSSL bundled with Git for Windows works)
- The phone's **BlackBerry Browser** (or the home-screen `reentry` shortcut).

## Quick start

**Linux / macOS (terminal):**

```sh
git clone https://github.com/skinnie/bb9900-root.git
cd bb9900-root
./reentry/start.sh
```

**Or use the GUI (all systems):**

- **Linux:** double-click the `BB9900-Reentry` desktop launcher (after
  `./reentry/install_autostart.sh`), or run `python3 reentry/gui.py`
- **macOS:** double-click `reentry/start.command` (first time: right-click → Open)
- **Windows:** double-click `reentry/start.bat`

The controller (`reentry/kit.py`) is cross-platform Python; `start.sh` and `stop.sh`
are just thin wrappers around it. The phone-storage export finds BlackBerry volumes
at `/media/...` or `/run/media/...` on Linux, `/Volumes/...` on macOS, and any drive
letter with a `BLACKBERRY` label or `BlackBerry` folder on Windows.

You can also check requirements from a terminal:

```sh
python3 reentry/deps.py check     # detected OS + tool status
python3 reentry/deps.py install   # run the automatic install plan
```

`start.sh` will:

1. Generate throw-away self-signed test certificates in `reentry/certs/` (first run only).
2. Start the local TLS test servers on the LAN host.
3. Print the exact URL to open on the phone, e.g.:

   ```
   http://192.168.1.75:8080/reentry?force=1
   ```

On the phone:

1. Connect to the same Wi-Fi.
2. Open the BlackBerry Browser and go to the URL printed by the script **once**.
3. The page runs one stage, then reloads itself to the next stage
   (`scan → baseline → encdec → snitrust → cipher → verify`).
4. The BlackBerry browser often closes the tab after a stage. When it does, reopen:

   ```
   http://<HOST-IP>:8080/reentry        (plain /reentry, WITHOUT force=1)
   ```

   Do **not** use `?force=1` again during the same run — that restarts from the scan stage.
   A home-screen shortcut to `http://<HOST-IP>:8080/reentry` is ideal for this.
5. Keep the screen awake while stages run.

Press `Ctrl-C` in the terminal to stop the kit (or use `./reentry/stop.sh`).

## One-time setup: make it one-tap after PC/phone reboot

On the computer (needs Python Tkinter for the graphical helper: `sudo apt install
python3-tk` on Debian/Ubuntu, `brew install python-tk` on macOS, Python from
python.org on Windows):

- **Linux:** `./reentry/install_autostart.sh`
- **macOS:** `./reentry/install_autostart_macos.sh`
- **Windows:** `powershell -ExecutionPolicy Bypass -File .\reentry\install_autostart_windows.ps1`

Each installs a login autostart entry that starts the background server and a
desktop launcher for the GUI. Remove with `--remove` (or `-Remove` on Windows).

The GUI (`reentry/gui.py`):

- reads this PC's Wi-Fi IP automatically (no hardcoding);
- shows the FIRST-TIME link and the BOOKMARK link with Copy buttons;
- shows clear step-by-step instructions and live phone activity;
- has Start server / Stop server buttons and **Auto / Light / Dark** theme switch
  (Auto follows the desktop dark-mode setting; choice is remembered);
- has a **System check** card that detects the OS (Linux distro / macOS / Windows),
  shows whether Python, Tkinter, OpenSSL and Git are present, and has an
  **Install missing** button that installs what is missing using the OS package
  manager (`apt`/`dnf`/`pacman`/`zypper`/`apk` via `pkexec` on Linux, Homebrew or
  `xcode-select` on macOS, `winget`/`choco` on Windows);
- has a lean card layout with rounded buttons and clear hierarchy;
- has a **Save links to phone (.txt)** button that writes `REENTRY_LINKS.txt` to every
  mounted BlackBerry volume (`BLACKBERRY1` internal memory and `BLACKBERRY2/BlackBerry`
  SD card when available). The phone cannot have Browser bookmarks created automatically
  by an unsigned app, so the text file is the easy copy/paste source.

It also creates:

- `reentry/logs/url.txt` — the force-start URL
- `reentry/logs/plain_url.txt` — the plain reopen URL
- `reentry/logs/kit.pid` — PID used by `reentry/stop.sh`

If the PC's LAN IP changes, create `reentry/config.env` (untracked) with
`HOST_IP=192.168.1.75` — or reserve that IP for the PC in your router. If you run
`start.sh` while the kit is already running, it now prints the existing URL and exits
instead of erroring.

On the phone (once):

1. Open the BlackBerry Browser and go to the **plain** URL from `plain_url.txt`
   (`http://<PC-IP>:8080/reentry`).
2. Add it as a **bookmark** (or set it as the Browser homepage if available). Only the
   first run needs `?force=1`; the bookmark is the plain URL.

After that, the routine after each phone reboot is:
**phone Wi-Fi on → open Browser → tap the bookmark → wait for verify page OK → browse.**
No PC terminal work needed as long as the computer is on and the kit autostarted.

Stop/remove the PC autostart:

```sh
./reentry/stop.sh
./reentry/install_autostart.sh --remove
```

## How do I know it worked?

Look at `reentry/web/beacons.log` and `reentry/web/served.log`, or watch the phone
page output. A successful run shows:

- `S292_STATUS ... st=600d0001`
- `S290_GCM_RSA_XHR_OK status=200`
- `S290_GCM_ECDSA_XHR_OK status=200`
- `S290_EC_RSA_XHR_OK status=200`
- `S290_EC_ECDSA_XHR_OK status=200`
- `S290_GOOGLE_OK`, `S290_GITHUB_OK`, `S290_EXAMPLE_OK`, `S290_WIKI_OK`

(`S290_CLOUDFLARE_ERR` is a known intermittent/always-failing favicon probe; it does
not mean TLS failed. `S289_CAP_ERR` is expected too — that probe is capture-only.)

Then try opening `https://www.google.com` or `https://example.com` in the Browser. You
do **not** need to reboot after the verify stage; the browser process stays patched
until you close/restart it or reboot. If you reboot, run the same phone step again
(no computer changes needed; the kit keeps logs/certs).

## Which apps work (important)

- **Stock BlackBerry Browser:** works after `/reentry` (the RAM patch lives in the
  Browser process).
- **Apps using the system Java HTTPS path** (for example BoldPodcasts): inherit the
  patch and can load TLS 1.2 feeds/APIs.
- **Hyperion Browser (Direct mode):** uses system `Connector.open`; it should inherit
  the patch when its in-app **C → Connection** is set to **Wi-Fi** and Wi-Fi permission
  is allowed. Its **Web mode** uses an external relay service and can fail.
- **Apps with their own TLS stack or relay service** (Opera Mini and similar): **not
  fixed by this kit.** They do not use the patched stock Browser/system TLS path, so
  they can still show no internet/connection errors. If such an app fails even on
  plain `http://` sites, also check its permissions under **Options → Device →
  Application Management → (app) → Edit Permissions → Connections** (allow Wi-Fi) and
  its own network/proxy settings.

## Troubleshooting

- **`ERROR: ports already in use`** — another staging server or kit is already running.
  Run `python3 reentry/kit.py stop` (or click **Stop server** in the GUI), then start
  again.
- **Phone cannot reach the page** — make sure phone and computer are on the same Wi-Fi
  (not guest/AP-isolated), and allow TCP 8080 (and 8443–8469) through the computer
  firewall. If the script picked the wrong network interface, set
  `HOST_IP=192.168.x.x ./reentry/start.sh`.
- **Page closes or says nothing** — expected on this browser; just reopen the plain
  `/reentry` URL and keep the screen awake. Check `served.log`/`beacons.log` for
  progress and retries.
- **Browser asks about an untrusted certificate** — accept/continue; the trust patch
  bypasses certificate validation during the session.
- **Wrong OS version** — this kit is only for **7.1.0.342**. Do not run it on 1098 or
  other builds until a matching profile is released.

## What's inside

- `kit.py` — cross-platform controller (`run` / `start` / `stop` / `status`; generates certs, starts/stops servers).
- `deps.py` — OS detection + dependency check/install (`openssl`, `git`, Tkinter) using the system package manager.
- `start.sh`, `stop.sh` — Linux/macOS wrappers around `kit.py`.
- `start.command` (macOS), `start.bat` + `install_autostart_windows.ps1` (Windows).
- `gui.py` — lean desktop GUI (auto IP, URLs, instructions, start/stop, Auto/Light/Dark themes, resizable/scrollable).
- `icon.png`, `icon_256.png`, `icon.ico` — BlackBerry TimeSync icon.
- `autostart.sh`, `install_autostart.sh`, `install_autostart_macos.sh` — login autostart + desktop launcher helpers.
- `config.env.example` — optional `HOST_IP`/`PYTHON` overrides (copy to `config.env`).
- `web/dyn_server_v2.py` — staging HTTP server (`:8080`), LAN-IP-aware page rendering.
- `web/templates/stage_*.js` — the six per-stage pages (V12 M1+M2 TLS 1.2 patch set).
- `servers/` — small local TLS test endpoints used by the verify stages
  (`ecgcm_server.py`, `tls_proxy_log.py`, `sni_server_8443.py`, `tls12_server_8445.py`,
  `raw_tls12_capture.py`).
- `certs/` and `logs/` — generated at runtime; not tracked by git.

Advanced background and research notes live under `astra_out_js/` and
`astra_out_js/claude_m2/` (`M2_V12_GCM_KEYMATERIAL_2026-12-27.md`, `AGENT_SYNC.md`).
