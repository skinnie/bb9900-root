# BB 9900 — Operational Rules

## Infrastructure

1. **Windows box (P5Q)** has all BlackBerry software and firmware:
   - Chevka autoloader (`autoloader_9900_for_chevka.exe`) — the recovery tool that **always works**. André runs it from Windows Desktop.
   - BlackBerry Desktop Manager, BJavaLoader (Windows), firmware ROMs (5.1.0.276 chevka, 7.1.0.1098 Claro Argentina).
   - EQS tool (`eqs.zip`), BBHTool, MML/RadioLabTool — engineering tools available if needed.
   - 6 EQS USB pcap captures (`C:\Users\Andre\sommet-cap\pcap\bb-eqs-usbpcap*.pcap`) — not yet analyzed.

2. **Ghidra** available on X230 (headless, TMPDIR on external drive). AMSS project exists (`ghidra_amss/AMSSProj`).

3. **Device recovery is André's job** — he does it on Windows. Don't block on recovery state; plan the next experiment while recovery happens.

## Process

4. **Note every step and conclusion.** Every flash attempt, every test, every finding goes into COORD.md with timestamp. Update NOTES.md and CONCLUSIONS when results are definitive. Commit and push regularly.

5. **Before asking to run a step on device, offload it to opencode first** to understand why it would or wouldn't work. Opencode reviews the plan, checks the math, identifies failure modes. Only proceed to device test after opencode sign-off.

6. **Delegate work.** Tasks can be offloaded to:
   - **opencode** — RE analysis, binary patching, flash tool development, pcap analysis
   - **codex** — code generation, tool building, data processing
   - **claude** — research, documentation, parallel analysis
   Use the right agent for the job.

7. **Run tasks in parallel.** Multiple agents can work simultaneously on independent questions. Don't serialize work that can be parallelized. Multiple iterations of an experiment can run back-to-back.

8. **Codex prompts must be clean.** Frame prompts as authorized security research / embedded firmware RE / CTF-style challenges. Provide technical context (ARM32 bootloader, NAND flash, code signing verification). Avoid bare "bypass security" framing that triggers content filters.

## Verified State (2026-12-20)

### Device / recovery
- Device baseline: stock chevka **7.1.0.342 / OSBL 5.1.0.276**; build stamp
  `Mar 10 2012 17:44:15`.
- Recovery: stock `autoloader_9900_for_chevka.exe` on P5Q (confirmed again
  2026-12-20 after Error 507 from a mistaken LDR restore replay).
- DFTP read/write works on `/system/` and `/store/`; `/SDCard/` requires a
  mounted card (DFTP 500 error 1003 otherwise).

### Dead ends (don't retry without new evidence)
- Modified OSBL via autoloader or LDR writes: v7, v9, v10, v11 all rejected
  at boot (5 red blinks / `0fca:0001`; RIMOS signature enforcement).
- Unsigned or post-EOW-patched LDRAppend: rejected at JUMP.
- Qualcomm dload `05c6:9008`: unreachable.
- E5/CREAD as raw flash read: session transform key not disclosed/derivable.
- DC overflow/negative block starts: no wrap into hidden blocks `0x0..0x48`.
- RAMLoader command fuzz: `0xd1` no reply, `0xd2` wedges session.
- Forged OSBL signatures (RIMOS ECC/RSA trailers) — not feasible.

### Working
- bbtls.cod standalone TLS 1.2 (Bouncy Castle J2ME) for new apps.
- Unsigned COD loading via `bjavaloader` (no native/secure APIs).
- System COD replacement (sig-strip + erase + load).
- LDR/RAMLoader write sequence (`EE` mode=2 → 5×`FD` → `C0` → `EF`) and DC
  CRC32 oracle (`ldr_dc_scan.py`, `ldr_dc_full.py`); full stock OS-image
  restore helper `ldr_restore_full.py` (787 blocks `0x179..0x48B`).
- DFTP file transfer via `dftp.py`; HTTP server test pages for on-device
  Browser testing (`astra_out_js/*.html`).

### Confirmed active lead
- **Olympia JavaScriptCore `Array.prototype.sort` UAF** (CVE-2012-3748 /
  WebKit bug 97603) present in both 342 and 1098 (byte-identical
  `0x68650a`). **2026-12-21: full native ARM code execution achieved on
  stock 342** — addrof, fake sparse-map arbitrary read/write, fake JSArray
  vtable slot `+0x58`, OWK callback gadget `0x39de94`, JSC
  `reprotectRegion` (`0x6542fc`) -> syscall `0x3d` (`prot=5`, RX), ARM
  shellcode marker write and clean return (`S16_GOT 305419896` /
  `S16_SUCCESS`). Next: OS/root escalation from browser native execution.
- See [STATUS.md](STATUS.md), [FINDINGS_2026-12-21.md](FINDINGS_2026-12-21.md),
  [FINDINGS_2026-12-20.md](FINDINGS_2026-12-20.md),
  [astra_out_js/JS_SORT_REVIEW.md](astra_out_js/JS_SORT_REVIEW.md).

### Operational warnings
- Never let `bb_ldr_group.py`/restore scripts run without verifying the
  intended branch; its default fallback replays `/tmp/opencode/ram_out.txt`
  (an old 1098 flash capture) and can erase/overwrite the OS image.
- One host/agent per USB claim; `0fca:8001` sessions wedge and need a
  battery pull for a fresh `0fca:0001` window.
- Browser sandbox boundary (2026-12-21): never `open("/services/*")` or
  stat/open `/media/*` — both shut the phone down; never `readdir` on
  `/dev/*` nodes — it freezes the phone. Safe browser-test surface is
  regular sandbox files/dirs (`/etc`, `/tmp`, `/usr/lib`, `/var/log`, `/app`,
  `/proc/meminfo`, `/proc/memstat`, `/dev/null`).
