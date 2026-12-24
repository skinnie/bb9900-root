# Signed Auto-Start Module Data Paths — Startup Data-Path Audit

Offline static analysis of boot-time data consumers among RRT-signed
auto-start modules on the BB 9900 (stock chevka 7.1.0.342 / OSBL
5.1.0.276). Sources: `chevka_extract/chevka_payload.bin` (SFI at VA
0x40000000), `databases.txt`, `astra_out_js/CLAUDE_BOOT_DATA_CONSUMERS.md`,
`astra_out_js/CLAUDE_BROWSER_REENTRY_REVIEW.md`.

---

## 1. Scope

This audit examines whether any RRT-signed auto-start system module reads
writable data (databases, NVS, VFS files) at boot and whether that data
path could influence browser launch or code loading behavior.

---

## 2. Browser Daemon (net_rim_bb_browser_daemon)

**Module type:** RRT-signed, auto-start  
**Boot behavior:** Registers as content/URL handler; does NOT auto-navigate

**Data inputs at startup:**
- Service Book (DB 0x6e) — reads `BrowserConfig` service record for
  connection parameters (proxy, encryption mode, compression)
- Browser Options (DB 0x18) — reads DefaultURL and configuration
- Browser Push Options (DB 0x19) — reads WAP Push acceptance policy

**Analysis:** The browser daemon reads its configuration from databases
at startup but does not open any URL automatically. The DefaultURL field
is consumed only when the user launches the browser or when another
application requests a browser session. No boot-time navigation occurs.

**Service Book influence:** The `BrowserConfig` service record (XML at
`0x47FAE4A3`) defines the browser's transport configuration. Fields
include content identifier, encryption mode, compression mode, and
connection UID. The service book does not contain a launch URL — it
defines *how* to connect, not *where* to navigate.

---

## 3. AppManager (net_rim_app_manager)

**Module type:** Core system, auto-start (early tier)  
**Boot behavior:** Manages startup tier execution, module lifecycle

**Data inputs at startup:**
- Module store index — reads installed module list from flash
- Application Permissions (DB 0x06, 20 records) — per-module permission
  bitmasks
- Code Module Group Properties (DB 0x22, 85 records) — JAD manifests,
  group type (System/NonSystem)
- EntryPoint Settings (DB 0x2d, 92 records) — application entry points
  and launch configuration

**Analysis:** AppManager reads module metadata and permission records at
boot. The Application Permissions database (DB 0x06) contains per-module
permission bitmasks. The Code Module Group Properties database (DB 0x22)
contains JAD manifests with group membership. Neither database contains
URLs or file paths that would trigger browser launch or code loading.

EntryPoint Settings (DB 0x2d, 92 records) defines which modules appear
in the app list and their launch parameters. This is the closest candidate
to a data-driven launch path, but entry points reference module names
(internal IDs), not arbitrary URLs or file paths.

---

## 4. Auto-Start Selector (net_rim_bb_autostartsel)

**Module location:** `0x44D9DC6F` in firmware string table  
**Module type:** System, auto-start

**Analysis:** The auto-start selector module coordinates which modules
start at boot based on their flags and tier assignments. It reads module
metadata from the JVM store. No evidence of external data input (database,
VFS file, or NVS) beyond the module flags embedded in the COD files.

---

## 5. Homescreen Module

**Data inputs at startup:**
- `/store/system/homescreen/` and `/system/homescreen/` (VFS)
- Icon Arrangement (DB 0x3a, 1 record)
- Theme Settings (DB 0x7c, 1 record)

**Analysis:** The homescreen reads layout data and icon arrangement from
both VFS and databases. These control visual arrangement of app icons.
No code-loading or URL-opening behavior was identified in the homescreen
data path. The homescreen presents app icons; launching an app requires
user interaction (tap).

---

## 6. Configuration Channel (DB 0x23, 5 records)

The Configuration Channel database contains provisioning records. On
carrier-managed devices, these can include service book updates and
application installation commands. On this consumer device (no IT policy),
the records are static.

**Analysis:** Configuration Channel records are processed by the
provisioning system at boot. They can trigger service book creation or
update, but on a consumer device without BES management, this channel
is dormant. No URL-opening or code-loading behavior was found.

---

## 7. atom.dat / info.mkf / Preload Files

As documented in `CLAUDE_BOOT_DATA_CONSUMERS.md`:

- **atom.dat:** Not present on the current device (`/system/` and
  `/store/system/` listings confirmed its absence)
- **info.mkf:** Read-only metadata manifest; no code-loading path
- **preloadcontrol.lst/bak:** First-boot-only; not re-processed on
  normal boots

None of these files contain URL or code-loading directives.

---

## 8. Summary Table

| Component | Data source | Contains URL/path? | Auto-launches browser? | Code loading? |
|-----------|-------------|-------------------|----------------------|---------------|
| Browser daemon | DB 0x18, 0x6e, 0x19 | Yes (DefaultURL in DB 0x18) | No (waits for invocation) | No |
| AppManager | Module store, DB 0x06/0x22/0x2d | No | No | Module loading (from store only) |
| Auto-start selector | Module flags | No | No | No |
| Homescreen | VFS + DB 0x3a/0x7c | No | No | No |
| Config Channel | DB 0x23 | Potentially (provisioning) | No (dormant on consumer) | No |
| Preload system | VFS files | No | No | First-boot only |

---

## 9. Findings

No RRT-signed auto-start module was found that reads a URL or file path
from writable storage and automatically opens it in the browser or loads
code from it at boot. The browser daemon is the only module that handles
URLs, but it requires explicit invocation (user action or inter-app
request) to navigate.

The closest data-driven path is the **Service Book** (DB 0x6e), which
defines the browser's connection parameters. However, the service book
controls transport configuration, not navigation targets.

The **Browser Options** database (DB 0x18) contains the homepage URL
(DefaultURL field), but this URL is loaded only when the browser is
launched — not automatically at boot.
