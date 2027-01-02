# BB 9900 TLS 1.2 Reentry Kit

Practical, PC-assisted HTTPS/TLS 1.2 for the **BlackBerry Bold 9900 (OS 7.1.0.342)**.

> **Verified on 7.1.0.342** — After a cold boot, the stock Browser passed TLS 1.2 CBC and GCM tests and loaded Google, GitHub, Example.com and Wikipedia ([run `R0823061`](STATUS.md#milestones)).
> The kit bypasses certificate validation during the session. These results confirm connectivity only. End-to-end success on 7.1.0.1098 remains unconfirmed.

The stock BlackBerry Browser on OS 7.1 is too old for most modern HTTPS sites. This kit
applies an in-memory TLS 1.2 patch inside the phone's own stock Browser process, so that
Browser can load modern HTTPS sites. Nothing is flashed and no app has to be installed
on the phone.

**Important scope:** the patch lives only in the stock Browser process. It does **not**
change the OS or other apps. BoldPodcasts works independently because it bundles its
own HTTPS library inside the app; Hyperion, Opera Mini and other apps keep using the
old unpatched OS/own network stack unless they are rebuilt or a true OS-wide patch exists.

> **Important:** the patch lives in RAM only — nothing is flashed or written to the
> phone's system files. After a phone reboot or Browser restart, open the Browser
> bookmark and run `/reentry` again (a reboot restores the stock memory image).
> Certificate checks are bypassed during the patched session, so do not log in to
> sensitive accounts while it is active.

---

## Start here (for normal users)

### What you need

- A **BlackBerry Bold 9900 running OS 7.1.0.342**.
- The phone and computer on the **same Wi-Fi network**.
- A PC running **Windows, macOS, or Linux**.
- This repository (download it with the green **Code → Download ZIP** button on GitHub,
  or `git clone` if you use Git).

The kit needs **Python 3 with Tkinter** (to run the helper app). On first run it also
needs **OpenSSL** to create local test certificates. **Git** is only needed to download
or update the files. You do **not** have to install those by hand: the app checks them
for you and has an **Install missing** button.

### Step 1 — Open the helper app

After downloading/extracting the repository:

| Your PC | What to double-click |
|---|---|
| **Windows** | `reentry\start.bat` |
| **macOS** | `reentry/start.command` (first time: right-click → Open) |
| **Linux** | `python3 reentry/gui.py` in a terminal, or install the desktop launcher with `./reentry/install_autostart.sh` and double-click **BB9900-Reentry** |

If Python is not installed yet, the launcher shows the download link or package command.
On Windows, tick **“Add python.exe to PATH”** and **“tcl/tk and IDLE”** when installing
Python from [python.org](https://www.python.org/downloads/).

### Step 2 — Check the System check card

The app detects your operating system and shows whether **Python, Tkinter, OpenSSL and
Git** are present:

- All green / ✓ — you are ready.
- Anything marked **MISSING** — click **Install missing**. The app shows the exact
  command, asks for confirmation, and uses your system package manager:
  - **Linux:** `apt`, `dnf`, `pacman`, `zypper` or `apk` (with a graphical password prompt)
  - **macOS:** Homebrew or `xcode-select`
  - **Windows:** `winget` or `choco` (Git for Windows includes OpenSSL)
- Then click **Check again**.

### Step 3 — Start the server

Click **Start server**. The app automatically fills in this PC's Wi-Fi IP and shows two
links:

- **FIRST TIME / RESTART** — use this once at the start.
- **BOOKMARK — EVERYDAY USE** — save this in the phone Browser for later.

Keep the phone and PC on the same Wi-Fi. Optional: click **Save links to phone (.txt)**
while the phone is connected by USB to write `REENTRY_LINKS.txt` to it.

### Step 4 — On the phone

1. Turn on phone Wi-Fi and connect to the same Wi-Fi as the PC.
2. Open the **BlackBerry Browser** (not Opera Mini or another third-party browser).
3. **First time only:** go to the **FIRST TIME** link shown in the app, for example:
   `http://<PC-IP>:8080/reentry?force=1`
4. The page runs several stages and reloads itself. If the tab closes or gets stuck,
   reopen the **BOOKMARK** link (the plain URL **without** `?force=1`).
5. Keep the screen awake. A cold run usually takes 10–60 seconds and several reopenings.
6. When the verify page shows `GOOGLE_OK`, `GITHUB_OK`, `EXAMPLE_OK` and `WIKI_OK`,
   HTTPS is active. Test `https://www.google.com` or `https://example.com`.
7. Bookmark the **BOOKMARK** link. After any phone reboot: open Browser and tap it.

### Optional — start the server automatically with your PC

- **Linux:** `./reentry/install_autostart.sh`
- **macOS:** `./reentry/install_autostart_macos.sh`
- **Windows:** `powershell -ExecutionPolicy Bypass -File .\reentry\install_autostart_windows.ps1`

This starts the background server at login and adds a desktop icon for the GUI. Remove
with the same command plus `--remove` (`-Remove` on Windows).

---

## Which apps work?

| App | HTTPS after `/reentry`? | Why |
|---|---|---|
| **Stock BlackBerry Browser** | **Yes** | The RAM patch is applied inside the stock Browser process |
| **BoldPodcasts 0.5.x** | **Yes, independently** | Bundles its own BoldHTTPS/BouncyCastle TLS client over a Wi-Fi socket; works with or without `/reentry` |
| **Hyperion Browser — Direct mode** | **No for modern HTTPS** | Uses the old OS `Connector.open(...)` stack in its own process, which `/reentry` does not patch. Plain HTTP should still work if its Wi-Fi permission is allowed and **C → Connection → Wi-Fi** is selected. **Web mode** uses an external relay and may not work either. |
| **Opera Mini and similar apps** | **No** | Opera Mini uses its own proxy service/protocol/network stack; the kit does not patch it |
| **Stock Email / other native apps** | **Not fixed** | They run in their own processes and do not receive the Browser-only RAM patch (not device-tested) |

The kit patches **only the stock Browser process**. It does **not** modify the OS or other
apps' memory, and it does not bundle a TLS library into other apps. If an app fails even
on plain `http://` sites, check its in-app connection setting (prefer **Wi-Fi**) and its
permissions under **Options → Device → Application Management → (app) → Edit
Permissions → Connections** (allow Wi-Fi). Otherwise, fixing other apps requires
integrating a TLS client like BoldHTTPS into that app (if source is available) or a true
OS-wide persistence solution.

---

## Troubleshooting

- **Phone cannot open the page:** make sure phone and PC are on the same Wi-Fi (not a
  guest/isolated network) and allow TCP ports `8080` and `8443–8469` through the PC
  firewall.
- **Wrong PC IP:** in the app click **Refresh IP**, or create `reentry/config.env` with
  `HOST_IP=192.168.1.75` (replace with your PC IP).
- **Tab closes during patching:** expected on the old Browser; reopen the plain
  `/reentry` link and keep the screen awake.
- **Stuck or restarted by mistake:** the first-time link has `?force=1`; do not reuse it
  during the same run — use the plain bookmark link instead.
- **Certificate warning:** accept/continue; validation is bypassed for the patched
  session only.
- **Hyperion Browser shows "Direct HTTPS failed":** its Direct mode uses the old OS
  HTTPS stack in its own process, which `/reentry` does not patch — modern HTTPS will
  still fail there (USB event log shows the old OS TLS stack returning a
  `TLSAlertProtocol` alert). Plain HTTP should still work: select **C → Connection →
  Wi-Fi**, allow Wi-Fi permission (**Options → Device → Application Management →
  Hyperion Browser → Edit Permissions → Connections → Wi-Fi = Allow**), and type the
  full URL including **`http://`** — Hyperion auto-prepends `https://` if you omit the
  scheme. Its **Web mode** uses an external relay and may fail too.
- **Opera Mini / other apps still offline:** the Browser-only patch does not touch
  them. USB event-log check on 2026-12-27 showed the old **Opera Mini 4.5** install
  failing with `IOException: APN is not specified` in `TcpClientConnection` — it tries
  the mobile/carrier TCP path instead of Wi-Fi, before any HTTP/HTTPS request. Use a
  newer Opera Mini build that supports Wi-Fi, or configure a working APN; fresh
  installing the old 4.5 build will not help. Other apps use their own or the old OS
  stack; check their Wi-Fi/network setting and app Wi-Fi permission first.
- **Wrong phone OS:** verified only on **7.1.0.342**. Do not use on OS 1098 or other
  builds until a matching profile is released.
- **Heavy modern sites:** may complete the TLS handshake but render badly; the old
  WebKit engine and 9900 CPU are the limit.

Full kit instructions and technical notes: [reentry/README.md](reentry/README.md).

---

## Project status and research notes (2026-12-27)

- **342 M1+M2 V12 (TLS 1.2 ECDHE-CBC and ECDHE-GCM): verified via `/reentry`.**
  Suites: ECDHE-RSA/ECDHE-ECDSA AES128-GCM-SHA256 (`C02F`/`C02B`) and
  AES128-CBC-SHA256 (`C027`/`C023`), plus fallback AES128-CBC-SHA256 (`003C`)
  and AES128-SHA (`002F`).
- Device run `R0702264` (07:03 UTC): GCM RSA/ECDSA handshakes + encrypted HTTP 200,
  CBC RSA/ECDSA handshakes 200, public Google/GitHub/Example/Wikipedia loads OK.
- **Persistence finding:** the hardware secure flag is ON (`ctx+0x70=1`), software flags
  are OFF, and BORK/volume/property routes are closed on 342. The practical route is the
  PC-hosted `/reentry` kit after each reboot (true persistence needs boot-chain research).
  Report: `astra_out_js/PERSISTENCE_RECHALLENGE_2026-12-27.md`.
- **Limitations:** RAM-only per browser process; TLS 1.3 unsupported; certificate
  validation bypassed during session; third-party apps with their own TLS stack are
  unaffected; OS 1098 profile not yet available.

More details:

- [reentry/README.md](reentry/README.md) — kit instructions, GUI, troubleshooting
- [REENTRY.md](REENTRY.md) — how to reapply patches after reboot
- [STATUS.md](STATUS.md) — current state and next milestones
- [docs/NEW_BROWSER_REQUISITES_BBOS71.md](docs/NEW_BROWSER_REQUISITES_BBOS71.md) — new browser/system HTTPS stack notes
- [docs/PERSISTENCE_ROADMAP.md](docs/PERSISTENCE_ROADMAP.md) — persistence blockers and directions
- [docs/ORGANIZATION.md](docs/ORGANIZATION.md) — repository layout roadmap
- [astra_out_js/AGENT_SYNC.md](astra_out_js/AGENT_SYNC.md) — chronological work log
- [rules.md](rules.md), [AGENTS.md](AGENTS.md) — assistant working conventions

## Repository layout

- `apps/` — small on-device app sources
- `reentry/` — self-contained cross-platform `/reentry` kit (GUI, controller, test servers)
- `src/tls_patch/` — maintained TLS patch builders + staging server snapshot
- `astra_out_js/` — research notes, assistant deliverables, task outputs
- `staging_web/`, `tls342/`, `tls12/` — legacy/experimental staging and reference material
- `docs/` — project documentation and organization plan

Local-only material (firmware installers, extracted files, assistant working mirrors,
logs, device dumps, private keys) is intentionally excluded by `.gitignore`.
