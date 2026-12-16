# BB 9900 Root + Bootloader Break — Handover for second opinion

Written 2026-12-13. Primary agent: Claude Code (BBNav session). Second opinion requested on getting **TLS 1.2 on stock apps**, **full root**, and a **Linux bootloader break** for the BlackBerry 9900 (Qualcomm MSM7x30).

## The three outstanding goals

1. **TLS 1.2 on stock apps** — stock browser/music/email HTTPS all use `net_rim_crypto.cod` (Java, app process). Classes already decoded & patch points mapped. Blocked below.
2. **Full root** — already have unsigned COD loading, DFTP R/W to `/system/`, database R/W. Not blocked, considered done for userland purposes. What we don't have: **AMSS/modem write access** and the ability to **patch the signed SFI**.
3. **Bootloader break (Linux)** — reach QC dload mode (`05c6:9008`) and patch `Ce_CodeSigning_verify` at VA `0x401ADCB4`. This single fix unblocks both #1 (via Java per-sib secure-API gate) and #2 (SFI edits).

## State right now (2026-12-13 ~17:35)

- Device at `0fca:0001`, LDRAppend.bin (180 736 B) uploaded into RAM at `0x40000000+`, JUMP command accepted by BL. Device entered a new 4-EP vendor config (0x01/0x81 + 0x02/0x82) but the final transition to `0fca:8001` RAMLoader never completes on Linux.
- EQS.exe (per version info "Efs Quakcom Solution" — a third-party repair-shop wrapper, NOT a RIM-authored tool; but its `Crot.dll` carries RIM-internal strings like `go/bbtoolauth` + `RTAS`, so Crot is a leaked RIM internal tool). Both PEs unsigned. Zip at `bb9900hack/eqs.zip` (25 638 060 B, sha256 `6f7b7e63...db062`). Will be launched manually on the P5Q Windows side later today to factory-restore the device via QC dload (`05c6:9008`), with USBPcap capturing the whole session. This is the **planned recovery path** — don't propose alternatives that require current-device access.
- Backups: full stock OS .cod set at `9900_loaderfiles_extracted/data1_extracted/` (2 106 files). stock `net_rim_crypto.cod` at `backup_orig/net_rim_crypto.cod`.

## Previously proven facts (don't re-litigate)

- **Java-layer TLS 1.2 patch mechanically works**: 2-byte `ireturn_sipush 0x0301 → 0x0303` flip in sib-10 of net_rim_crypto.cod parses + loads via `bjavaloader erase + load` through the already-patched `checkModuleSignature` (`cod-patch-verifier`). See `[[bb9900-system-cod-replace]]` memory.
- **Blocker on #1**: a *separate* per-sib "secure API authority" linker gate denies when the sib is sig-stripped. Located at file offset `0x1E7CAC` in `rim0x07001204.sfi` (ARM allow/deny return pattern), and the SFI is signed by AMSS — can't be patched without breaking the signature.
- **AMSS SFI is signed**: 3 RIM-signed sections (SHA1+SHA256+SHA512+ECC). Any byte edit → App Error 200. See `[[bb9900-sfi-signed]]`.
- **OSBL does NOT verify AMSS at boot** (`USB_BOOTLOADER_ANALYSIS.md`). So if we can get into dload and corrupt AMSS, we patch `Ce_CodeSigning_verify` and the modem accepts our modified SFI going forward. Full attack chain documented in that file — unlock cmd 0x0B with 8× `0xFF` password, patch at VA `0x401ADCB4` with `01 00 A0 E3 1E FF 2F E1` (MOV R0,#1; BX LR).
- **BB 9900 brick state = recoverable**: ec_agent on `0fca:8004` indefinitely, mass storage attached, JavaLoader accepts commands after a USB reset. Classic App Error 507 path. EQS.exe or Windows Apploader /nojvm restores.

## The Linux Blocker (THIS is what we need second opinion on)

**Problem**: after uploading LDRAppend.bin via BL on `0fca:0001` and sending the JUMP command, the Windows Apploader fires a sequence to make the device re-enumerate as `0fca:8001` RAMLoader. On Linux this fails:

```
ctrl(0x23, SET_FEATURE,   wVal=0x0002, wIdx=6)
ctrl(0x23, CLEAR_FEATURE, wVal=0x0010, wIdx=2)
ctrl(0x23, SET_FEATURE,   wVal=0x0004, wIdx=2)
ctrl(0x23, CLEAR_FEATURE, wVal=0x0014, wIdx=2)
ctrl(0x23, CLEAR_FEATURE, wVal=0x0002, wIdx=6)
ctrl(0x23, CLEAR_FEATURE, wVal=0x0012, wIdx=6)
ctrl(0x40, 0xAB, wVal=0, wIdx=0, data=5e 04 01 00 64 4a 00 0a 25 00 02 04)
```

- All 6 class-recipient OTHER requests (`bmRequestType=0x23`, which is Host→Device/Class/Other) time out at 3 s via libusb AND via raw `ioctl(USBDEVFS_CONTROL, …)` on `/dev/bus/usb/<bus>/<dev>` (tried both this session).
- Subsequent vendor 0xAB returns EPIPE (libusb) or similar on raw ioctl.
- Pcap from Windows (`flash2.pcap` phase B→C transition, frames 10097-10140) shows these exact bytes going to the exact same device successfully.

**Hypotheses, pick apart & extend:**

A. **usbfs/kernel is filtering `recipient=Other (3)`**. Kernel source: `drivers/usb/core/devio.c:proc_control()` — check what Linux allows for the OTHER recipient. Some kernels drop/translate it. Could a specific `URB_TYPE_CONTROL` flag or `USBDEVFS_URB_SHORT_NOT_OK` make it pass? Check `usbdev_ioctl` CAP masks.

B. **Interface claim / detach state**. On Windows the Apploader likely doesn't CLAIM the interface through a userspace API the way libusb does — WinUSB vs the native BlackBerry USB driver may route Class/Other reqs via the device filter chain, not the function driver. On Linux we always have to claim; maybe claiming rejects follow-on Class/Other. Try `usbfs` without claim / with `USBDEVFS_DISCONNECT`.

C. **Timing**. Pcap shows `SET_CONFIGURATION(0)` → ~2.1 s idle → re-read descriptors → the 6 Class/Other reqs. Our retry at ~2.1 s waited the right amount — but maybe the device wants a specific descriptor READ pattern in between, and Linux's claim runs its own enumeration under the hood. Verify by comparing `tshark -i usbmonN` of the Linux attempt vs the Windows pcap byte-for-byte at the URB level.

D. **The Windows driver sends them as SETUP packets outside any pipe**. They may be class-level device-filter requests handled by the parent USB hub/composite driver, not the function driver. In that case Linux's usbfs will never deliver them because they aren't on the function endpoint. Investigate parent-hub routing.

E. **Device actually accepts the reqs if preceded by the JUMP being completed differently**. We sent JUMP as a BL protocol command (region=0x0205F0 addr=0x40000000). Is there a second variant? Does the pcap show a slightly different JUMP payload?

F. **Wine passthrough**: run Windows Apploader.exe under Wine with libusb-win32 or `winusb.dll` passthrough. Precedent: this works for some vendor-specific flows where Linux libusb chokes. Docs: [libusb/libusb issues #1234](https://github.com/libusb/libusb/) and Wine's `winehq.org/pipermail` archives for `libusbK`/`winusb`.

G. **Bypass the LDR jump entirely**: EQS uses a signed QC BootROM RAM image (`Qc.bin`, "FORM...REDFEDMP"), which enters dload through the Qualcomm side — no LDR jump needed. Worth RE'ing Qc.bin + Crot.dll to see if we can replicate the dload trigger on Linux from scratch.

**Deliverables we would value:**

1. A **Linux solution** to the 0xAB-after-LDR-jump problem (paths A/B/C/D above), with a working reproduction script.
2. OR a detailed **Qc.bin / Crot.dll teardown** showing how EQS enters dload and what the signed packet looks like, so we can clone that behaviour on Linux without needing Windows at all (path G).
3. OR a path we haven't considered.

## Key files in `bb9900hack/`

| File | Purpose |
|------|---------|
| `bb_ramload.py` | Stages 1→2a (works) + 2b LDR upload (works) + 3 trigger (BLOCKED) |
| `bb_flash_linux.py` | Older BL protocol tool; broken for current state |
| `dload_tool.py` | HDLC dload protocol — ready for when we reach `05c6:9008` |
| `USB_BOOTLOADER_ANALYSIS.md` | Full attack chain docs, VAs, command table |
| `HARDWARE_TEST_PLAN.md` | Hardware/physical entry methods |
| `LDRAppend.bin` | Stage-2 RAMLoader binary, extracted from flash2.pcap |
| `flash2.pcap` | Full Windows Apploader /nojvm capture (223 MB) |
| `eqs.zip` | RIM Emergency Qualcomm Service recovery tool |
| `9900_loaderfiles_extracted/` | Stock OS .cod set + firmware blobs |
| `rim0x07001204.sfi` | AMSS modem firmware (signed) |

## Key memories (in Claude Code's `.claude/projects/.../memory/`)

- `bb9900-flash-protocol.md` — THE definitive protocol reference, including the Linux Blocker description
- `bb9900-brick-state.md` — recovery recipes
- `bb9900-root-access.md` — current root status
- `bb9900-sfi-signed.md` — why we can't edit the SFI
- `bb9900-tls12-patch-plan.md` — Java-side patch plan and the sib-10 blocker
- `bb9900-stock-tls-location.md` — why net_rim_crypto.cod is the right target
- `bb9900-autonomous-mandate.md` — André's instruction: don't ask, don't quit on this

## Firmware specifics (so you can jump straight in)

- BB 9900 Hardware ID: `0x7001204`
- OS VM version: `7.1.4.74`
- CPU: Qualcomm MSM7x30 (ARM Cortex-A8 + modem processor)
- AMSS base address: `0x40000000` (SFI VA = `0x40000000 + (file_offset - 0x14)`)
- `Ce_CodeSigning_verify`: VA `0x401ADCB4`, file offset `0x1ADCC8`
- SFI file: `rim0x07001204.sfi`, 69 103 172 B

## What NOT to suggest

- "Just use the proxy / helper / middle-box for TLS 1.2" — vetoed by user, see `[[focus-re-not-workarounds]]`
- "Patch the verifier at runtime via Java hook" — the verifier is in the signed modem firmware, not Java
- "Just reload the stock OS" — we know; recovery is already planned via EQS
- "Try the Windows Apploader" — we have it, same tool is EQS's cousin; question is Linux reproduction

## Interactive contact

Primary Claude session is `BBNav` on the local machine (uds socket). Opencode can message via whatever cross-session glue is set up, or write findings back into this file and the primary session will pick them up.

---

*Fire-and-forget welcome. Second opinion wanted on the Linux Blocker above, not on recovery (that's handled).*
