# BBOS 7 (Bold 9900) WLAN IE Vulnerability Analysis

## Firmware Analyzed
- **File**: `rim0x07001204.sfi` from `9900M_PBr7.1.0_rel2940_PL5.1.0.705_A7.1.0.1098`
- **Platform**: Qualcomm MSM8655 (ARMv7 Thumb-2)
- **Size**: 66 MB native ARM firmware image
- **Code region**: ~0x1F00000–0x2F00000 (205 × 64KB blocks with >50 BL instructions)

## Key Finding: BBOS 7 Has the Same wpa_supplicant Stack (but with patches)

### Evidence of Shared Codebase
- `wpa_supplicant` string present (9 occurrences, at ~0x023A1DCA)
- `wpa_parse_wpa_ie_wpa` and `wpa_parse_wpa_ie_rsn` functions exist (at ~0x02EB1C52)
- `mgmt::assoc_resp cb` and `mgmt::reassoc_resp cb` strings at 0x02498DF6
- Assertion: `hdr->code == VENDOR_SPECIFIC` at 0x01389FB9
- WPA IE OUI 0x0050F201 found 15 times; WMM OUI 0x0050F202 found 7 times

### IE Parsers Found
85 `CMP #0xDD` (Vendor-Specific IE) instructions in code regions, clustering in:
1. **assoc_info parser** at 0x423A2A80 (Thumb-2)
2. **mgmt handler** at 0x4249AB9E (Thumb-2)
3. **Qualcomm WLAN driver** layer at 0x42BF5xxx (8 hits — IE dispatch)

### CRITICAL: Frame Boundary Check IS Present in BBOS 7

The `assoc_info` IE parser (function at ~0x423A2A9E) shows:

```arm
423a2aa0:  ldrb  r0, [r4, #1]       ; read IE length byte
423a2aa2:  adds  r6, r0, #2         ; r6 = ie_length + 2
423a2aa4:  cmp   r6, r5             ; compare with REMAINING BUFFER SIZE (r5)
423a2aa6:  ble   0x423a2ab6         ; only continue if length+2 <= remaining
423a2aa8:  ... error log path ...   ; "Truncated IE in assoc_info"
423a2ab6:  ldrb  r1, [r4]           ; read IE id
423a2ab8:  cmp   r1, #0xDD          ; is it Vendor-Specific?
...
423a2b48:  subs  r5, r5, r6         ; remaining -= (ie_length + 2)
423a2b4a:  add   r4, r6             ; pointer += (ie_length + 2)
423a2b4e:  cmp   r5, #2             ; at least 2 bytes left for next IE header?
423a2b50:  bge   0x423a2aa0         ; loop
```

**Compare with the vulnerable BBOS 5/6 code on the Curve 9300:**
```c
// BUG: Only checks len < 0xC4 (195), NOT frame boundary!
if (len + 2 < 0xC4) {
    memcpy(parsed_frame + 0x15, pos, len + 2);  // OVER-READ
}
```

The BBOS 7 code checks `ie_length + 2 <= remaining_buffer_size` **before** processing the IE,
rather than the fixed 0xC4 limit. The error strings confirm this:

- `"Error!!! Incorrect IE Length leading to read or write buffer overflow, ie_length = %d, Truncated ie_length = "` (0x015941F4)
- `"Error!!! Incorrect ie_length or Buffer overflow; ie_length = %d and Space left to read = %d"` (0x015942FB)
- `"Truncated IE in assoc_info"` (0x023A2DD0)

## Verdict: OTA-1 Exploit Does NOT Apply to the Bold 9900

The specific vulnerability (unchecked `vendor_ie_len` in the IE parser) was **patched** in BBOS 7.
The firmware includes proper frame boundary checks before processing each IE.

## What This Means for App Development

The OTA-1 WiFi exploit path to kernel RCE is **closed** on the 9900. The app development
barriers on this dead platform remain:

### Still Locked Without an Exploit
1. **RIM Code Signing** — 2278 classes require RIM signature (secure index 1–4). The signing
   server (cs.rim.net) is dead. Without kernel access, no way to call these APIs unsigned.
2. **Root CA Certificates** — `net_rim_DoDRootCerts` and `net_rim_MIDPRootCerts` are
   signature-level 1. Can't inject custom CAs without privilege.
3. **HTTPS to Modern Servers** — OS has old root CAs (many expired), and TLS 1.0/1.1 only.
   Even if you could inject a CA, many servers won't negotiate down.
4. **Native Code Execution** — JVM native method gate blocks unsigned native calls.

### What Still Works Without Exploits
1. **Public API apps** (secure index 255) — bbnav and similar apps use only public APIs and
   work fine unsigned. All 1785 OS classes audited; 51 used by bbnav are all public.
2. **WiFi HTTP** — plain HTTP still works. Useful for local servers (bbnav maps, etc).
3. **GPS** — location API is public (goes through user permission, not signature).
4. **SD card** — file I/O is public.
5. **Bluetooth** — most BT APIs are public.

### Alternative Attack Surfaces to Investigate
If the goal is to get privileged access on the 9900 for development purposes:
1. **USB protocol** — the firmware has USB handlers (Bugdisp, RIM-BootLoader, RIM-RAMLoader).
   The USB stack may have its own vulnerabilities.
2. **Bootloader/RAM loader** — the boot sequence at the start of the .sfi may allow unsigned
   code loading under certain conditions (recovery mode, development mode).
3. **JVM bytecode** — the JVM itself runs unsigned .cod bytecode. If the JVM has a bug in
   bytecode verification, crafted .cod files could escape the sandbox.
4. **BES/IT Policy** — the IT policy engine controls some signature requirements. Crafted
   IT policy data might weaken or disable signing checks.
5. **Qualcomm modem** — the baseband processor (EM7305 on FZ-M1, MSM on 9900) has its own
   firmware. Baseband exploits could provide a path to the application processor.

## Files
- `rim0x07001204.sfi` — extracted from `fw-wine/drive_c/.../UMTS/`
- `Java/` — 1433 .cod files (Java bytecode, same analysis as bbsim/os-jars)
- `*.alx` — application loader XML descriptors
