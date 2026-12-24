# Boot-Time Writable-Data Consumer Audit

Offline static analysis of boot-time consumers of writable data on the
BB 9900 (stock chevka 7.1.0.342 / OSBL 5.1.0.276). Sources:
`chevka_extract/chevka_payload.bin` (string searches),
`astra_out_js/CLAUDE_VFS_RECORD_REVIEW.md` (VFS mount topology),
`NOTES.md`, `external_refs/Blackberry-9930-Research/notes/`.

Writable partitions: `/store` (FAT on mmc1) and `/system` (FAT on mmc2).

---

## 1. Candidate Summary

| # | Path | Consumer | Boot timing | Format | Data-only influence | Risk/Rollback |
|---|------|----------|-------------|--------|--------------------|----|
| 1 | `/system/atom.dat` | AtomManager | Early boot | Binary DB | Unlikely | Medium / delete file |
| 2 | `/store/system/atom.dat` | AtomManager | Early boot | Binary DB | Unlikely | Medium / delete file |
| 3 | `/system/preloadcontrol.bak` | Preload manager | First boot | Text list | None (read-only ref) | Low / delete |
| 4 | `/system/preloadresult.lst` | Preload manager | First boot | Text list | None (output file) | Low / delete |
| 5 | `/system/info.mkf` | System info | Early boot | MKF binary | Low | High / restore backup |
| 6 | `/store/system/info.mkf` | System info | Early boot | MKF binary | Low | High / restore backup |
| 7 | `/store/applications/*.cod` | JVM module store | Boot reconciliation | COD binary | Yes (module load) | Medium / erase module |
| 8 | `/store/appdata/rim/.xmlcb/` | XML config cache | App init | XML | Low | Low / delete dir |
| 9 | `/store/appdata/rim/fonts/` | Font engine | UI init | Font data | None | Low / delete dir |
| 10 | `/store/system/homescreen/` | Homescreen | UI init | Binary/config | Low | Low / delete dir |
| 11 | `/system/homescreen/` | Homescreen | UI init | Binary/config | Low | Low / delete dir |
| 12 | `/store/system/toolkit/` | UI toolkit | UI init | Binary/config | Low | Low / delete dir |
| 13 | `/store/certs/` | Certificate store | TLS init | DER/PEM | None useful | Low / delete dir |
| 14 | `/store/home/user/system/` | User settings | Late boot | Binary DB | None useful | Low / delete dir |
| 15 | `/store/tmp/` | Temp/scratch | Various | Any | Marker file | Low / delete file |
| 16 | Browser config paths | Browser | App launch | Various | Config change | Low / delete file |

---

## 2. Detailed Analysis

### 2.1 — `/system/atom.dat` and `/store/system/atom.dat`

**Firmware evidence:** Two string references:
```
0x4DF44DF9: "file:///store/system/atom.dat"
0x4DF44E2F: "file:///system/atom.dat"
```

**Consumer:** The "atom" (atomic transaction) database is a system-level
persistence store used by multiple OS components. The dual paths suggest
the system tries both locations (mmc2 first, mmc1 fallback, or vice versa).

**Format:** Proprietary binary database. Without format documentation,
crafting a valid entry requires either reverse-engineering the record
format from firmware or capturing a known-good file via `/store` read.

**Data-only influence:** Unlikely for direct code execution. The atom DB
stores application state and configuration data. Corrupting it could cause
system behavior changes but not controlled execution. The DB likely has
integrity checks (checksums or magic bytes).

**Boot timing:** Read during early boot by system services before user apps.

**Risk:** Medium. Corruption could prevent boot (soft-brick recoverable via
wipe or OS reload). **Rollback:** Delete the file; system recreates defaults.

### 2.2 — Preload control files

**Firmware strings:**
```
0x4DF450F4: "preloadcontrol.bak"
0x4DF4510C: "preloadcontrol.lst"
0x4DF45124: "preloadresult.lst"
```

Adjacent strings include `pictures/`, `ringtones/`, `samples/` — this is
the first-boot preload system that copies default media content.

**Consumer:** The preload manager reads `preloadcontrol.lst` (and `.bak`)
at first boot to determine which default applications and media to install.
`preloadresult.lst` records the outcome.

**Format:** Text-based list of file paths/module names.

**Data-only influence:** None useful. These files are read only during
initial device setup or after a full wipe. On a running device, they
are historical records. Even if modified, the preload manager does not
re-process them on a normal reboot.

### 2.3 — `info.mkf`

**Firmware strings:**
```
0x4CEA8AE5: "SDCard/blackberry/system/info.mkf"
0x4CEA8B09: "file:///store/system/info.mkf"
0x4CEA8B27: "file:///system/info.mkf"
```

**Consumer:** The MKF (Manifest/Key File) is a system information manifest
read by multiple components. Three locations are tried: SD card, `/store`,
and `/system`. The SD card path suggests this is part of the carrier/OEM
customization system.

**Format:** MKF binary format (proprietary). Contains metadata about the
OS build, carrier branding, and device configuration.

**Data-only influence:** Low. The MKF is a metadata/branding file, not an
executable loader. Modifying it could change displayed carrier info or
trigger a customization path, but is unlikely to achieve code execution.
An invalid MKF would likely be rejected silently.

**Risk:** High if the original is overwritten (device may display wrong
info or fail carrier checks). **Rollback:** Restore from backup; the
`/system` copy on mmc2 may serve as fallback.

### 2.4 — `/store/applications/*.cod`

**Observed behavior:** The `/store/applications/` directory contains
installed JVM modules (`.cod` files, sometimes as JAR/ZIP containers).

**Consumer:** The JVM boot reconciliation process scans this directory and
the module store index. At boot, the JVM:
1. Enumerates modules in the store
2. Verifies integrity (CRC, signature status)
3. Links modules (`VM:LINK`)
4. Runs startup-tier modules (subject to RRT gate)

**Data-only influence:** **Yes — this is the primary module injection path.**
A `.cod` file placed in `/store/applications/` via FAT write would be
discovered at next boot. However:
- Unsigned modules are accepted but denied auto-start (RRT gate)
- Signed modules require valid RSA-1024 signatures
- Modules that update a previously-signed version trigger strict checking

**To install a module via direct FAT write:**
1. Write the `.cod` file to `/store/applications/`
2. Update the module store index (format unknown — may be a database or
   directory listing)
3. Reboot
4. JVM discovers and processes the module

**Gap:** The module store index format is not documented. A raw file write
without updating the index may not be recognized by the JVM.

**Risk:** Medium. A malformed .cod could cause JVM errors but the system
should recover by deleting the module. **Rollback:** Delete the file.

### 2.5 — `/store/appdata/rim/.xmlcb/`

**Firmware string:**
```
0x4A112957: "file:///store/appdata/rim/.xmlcb/"
```

**Consumer:** XML configuration/callback cache used by RIM system apps.
Read during application initialization, not early boot.

**Data-only influence:** Low. XML config files could change app behavior
but are unlikely to influence code loading or achieve execution. The XML
parser likely validates against a schema.

### 2.6 — Homescreen configuration

**Firmware strings:**
```
0x4CCA94AB: "file:///store/system/homescreen/"
0x4CCA94CB: "file:///system/homescreen/"
```

**Consumer:** The homescreen app reads layout and configuration data from
these paths during UI initialization.

**Data-only influence:** Low. Could potentially change which apps appear
on the homescreen or their arrangement, but cannot inject code execution.
The homescreen data format is a binary/config format, not a script.

### 2.7 — Browser configuration

**Firmware string:**
```
0x4E4336C0: "homepage"
```

The browser's homepage and configuration are stored somewhere under
`/store/appdata/` or in the atom database. No direct config file path
(`browser.cfg`, `homepage.url`) was found in firmware strings.

**Consumer:** The browser app, loaded on demand (not at boot).

**Data-only influence:** Could redirect the browser's homepage to a
controlled URL. This is useful only if combined with the existing
browser-process exploit — the browser must be launched manually.

### 2.8 — `/store/tmp/`

**Firmware strings:**
```
0x4DF44E0F: "file:///store/tmp/"
0x4E2D475F: "file:///store/tmp/"
```

**Consumer:** General scratch space. No boot-time consumer identified.

**Data-only influence:** None for execution. Useful as a **persistence
marker**: write a known file, reboot, check if it survives. Confirmed
viable in prior analysis.

---

## 3. Priority Ranking

Ranked by potential for persistent execution or control:

### Tier 1 — Highest potential

**`/store/applications/*.cod` (Module injection)**
- The only path that directly involves code loading
- Limitation: unsigned modules denied auto-start; signed modules require
  valid RSA-1024
- Action: Probe whether a `.cod` file written via FAT to
  `/store/applications/` is discovered by the JVM at boot
- If the JVM store index can be manipulated, this becomes the primary
  persistence vector

### Tier 2 — Medium potential

**`/system/atom.dat` or `/store/system/atom.dat` (State injection)**
- System-wide persistence database read at early boot
- Could modify app permissions, settings, or behavior
- Requires reverse-engineering the atom DB format
- Action: Read the existing `atom.dat` via `/store` alias, analyze format

**`/system/info.mkf` or `/store/system/info.mkf` (Customization hijack)**
- Read at boot by multiple components
- Could redirect carrier customization logic
- Requires understanding MKF format
- Lower priority: unlikely to achieve code execution

### Tier 3 — Low potential (configuration changes only)

**Homescreen, XML config, fonts, toolkit** — Can change UI behavior but
not achieve code execution. No boot-time code loading path identified.

**Browser homepage** — Can redirect browser but requires manual launch.
Combined with the existing browser exploit, this creates a one-click
re-entry path (user opens browser → navigates to attacker page → exploit
re-runs). However, this is not automatic at boot.

### Tier 4 — Baseline/diagnostic

**`/store/tmp/` marker file** — Persistence check only. No execution path.

---

## 4. Boot-Time Execution Path Analysis

The critical question is: **does any writable-data consumer execute code
or load modules from a path we can write to?**

### Module loading paths

The JVM module store under `/store/applications/` is the only identified
code-loading path from writable storage. The JVM boot sequence:

1. Reads module store index from flash
2. For each module: verify CRC, check signature status, link
3. For auto-start modules: check RRT signature → allow or deny

The module store index likely resides in flash alongside the `.cod` files,
possibly as a separate database file or as metadata embedded in the
filesystem structure. Without the index format, raw `.cod` file injection
is speculative.

### Native code loading

No evidence of native (ARM) code loading from `/store` or `/system` paths
at boot. The bootloader chain (BootROM → PBL → SBL → AMSS → Nessus/OKL4)
loads from fixed flash partitions, not from FAT filesystems.

### Script/config parsers

No evidence of a boot-time script interpreter or config parser that
processes user-writable files and can influence code loading or execution.
The preload system is first-boot-only. The homescreen and app configs
affect UI layout, not code paths.

---

## 5. Recommended Test Sequence

1. **Persistence marker:** Write a file to `/store/tmp/testmarker.txt`
   via FAT, reboot, verify it persists (baseline check).

2. **Module store enumeration:** Read the contents of `/store/applications/`
   to understand the directory structure and identify any index files.

3. **Atom DB capture:** Read `/store/system/atom.dat` or
   `/system/atom.dat` via FAT, analyze format offline.

4. **COD injection probe:** Write a minimal unsigned `.cod` to
   `/store/applications/`, reboot, check event log for JVM discovery.

5. **Browser re-entry:** If browser config is writable, set homepage to
   the OTA exploit page for one-click re-exploitation after reboot.

---

## 6. Summary

Of all boot-time writable-data consumers identified in the firmware, only
`/store/applications/*.cod` involves code loading. All other paths consume
configuration or metadata that cannot directly achieve execution. The
module injection path is blocked by the RRT signature gate for auto-start,
but a manually-launched unsigned module or a browser homepage redirect
could provide a user-triggered re-entry path after reboot. The atom
database is the most promising unexplored vector for persistent
configuration influence at boot.
