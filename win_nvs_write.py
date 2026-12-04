#!/usr/bin/env python3
"""
BB 9900 NVS Property 0x32 Write — Windows
==========================================
Sets NVS property 0x32 to 0 (signing bypass = root).

TWO strategies, run in order:

Strategy A: BbDevMgr COM interface
  - Uses the installed BbDevMgr.exe COM server (from BB Desktop Software)
  - Opens channels by name, auth is handled by the COM layer
  - Tries: RIMDeviceConfig, DesktopMgr, then other known channel names
  - On each channel: attempts 0x92 (NvStoreDump write) and 0x93+sub-cmds

Strategy B: USBPcap + Wireshark (manual)
  - Captures raw USB traffic while running BbDevMgr via COM
  - Saves a .pcapng for analysis on Linux
  - Instructions printed if COM approach doesn't yield NVS write

Requirements:
  pip install pywin32         # for win32com.client
  pip install pyusb           # for Strategy B fallback
  BB Desktop Software installed (for BbDevMgr.exe COM)

If BB Desktop Software is NOT installed:
  Run Strategy B manually — it guides you through USBPcap capture.
"""

import struct, sys, time, os, subprocess

# ---- COM Interface (Strategy A) ----

def strategy_a_com():
    """Try BbDevMgr COM interface to open channels and write NVS."""
    try:
        import win32com.client
        import pythoncom
    except ImportError:
        print("ERROR: pywin32 not installed. Run: pip install pywin32")
        return False

    pythoncom.CoInitialize()

    # Try to instantiate BbDevMgr COM objects
    # Known ProgIDs from the type library:
    progids = [
        'BBDEVMGRLib.BbDevMgr',
        'BBDEVMGRLib.BBDevMgr',
        'BBCFPCOMLib.BBCfpCom',
        'BBCFPCOMLib.BbCfpCom',
        'BbDevMgr.BbDevMgr',
        'BBDevMgr.BBDevMgr',
    ]

    mgr = None
    for pid in progids:
        try:
            mgr = win32com.client.Dispatch(pid)
            print("  COM object created: %s" % pid)
            break
        except Exception as e:
            pass

    if mgr is None:
        print("  No BbDevMgr COM object found.")
        print("  Is BB Desktop Software installed?")
        # Try listing registered COM classes
        try:
            import winreg
            for sub in ['BBDEVMGRLib', 'BBCFPCOMLib', 'BbDevMgr']:
                try:
                    key = winreg.OpenKey(winreg.HKEY_CLASSES_ROOT, sub)
                    print("    Found registry key: %s" % sub)
                    winreg.CloseKey(key)
                except FileNotFoundError:
                    pass
            # Also check for the DLL/EXE
            for path in [
                r'C:\Program Files\Research In Motion\BlackBerry Desktop Software',
                r'C:\Program Files (x86)\Research In Motion\BlackBerry Desktop Software',
                r'C:\Program Files\Common Files\Research In Motion',
                r'C:\Program Files (x86)\Common Files\Research In Motion',
            ]:
                if os.path.isdir(path):
                    print("    Found: %s" % path)
                    for f in os.listdir(path):
                        if 'bbdevmgr' in f.lower() or 'cfp' in f.lower():
                            print("      %s" % f)
        except Exception:
            pass
        return False

    # Enumerate available methods
    print("\n  COM methods available:")
    try:
        import win32com.client.gencache
        ti = mgr._oleobj_.GetTypeInfo()
        ta = ti.GetTypeAttr()
        print("    %d methods:" % ta.cFuncs)
        for i in range(ta.cFuncs):
            fd = ti.GetFuncDesc(i)
            names = ti.GetNames(fd.memid)
            print("    [%d] %s (params=%d)" % (i, names[0] if names else '?', fd.cParams))
    except Exception as e:
        print("    (typeinfo error: %s)" % e)
        # Try dir() instead
        try:
            attrs = [a for a in dir(mgr) if not a.startswith('_')]
            print("    Attributes: %s" % ', '.join(attrs[:30]))
        except:
            pass

    # Try opening channels
    channels_to_try = [
        'RIMDeviceConfig',
        'DesktopMgr',
        'RIMDeviceFileAccess',
        'BlackBerry_Backup',
        'BBPIN',
        'RIM_JavaLoader',
    ]

    for ch_name in channels_to_try:
        print("\n  --- Trying channel: %s ---" % ch_name)
        try:
            # Try different open methods
            for method in ['OpenChannelW', 'OpenChannelSafeW', 'OpenChannelRequestW']:
                try:
                    result = getattr(mgr, method)(ch_name)
                    print("    %s('%s') = %s" % (method, ch_name, result))
                    # If we got a channel, try sending NVS commands
                    try_nvs_on_channel(mgr, ch_name)
                    break
                except AttributeError:
                    pass
                except Exception as e:
                    print("    %s('%s'): %s" % (method, ch_name, e))
        except Exception as e:
            print("    Error: %s" % e)

    pythoncom.CoUninitialize()
    return True


def try_nvs_on_channel(mgr, ch_name):
    """Once a channel is open, try to send NVS commands."""
    print("    Channel '%s' opened — trying NVS operations" % ch_name)

    # Try to find Send/Read/Write methods on the COM object
    for method_name in dir(mgr):
        if any(kw in method_name.lower() for kw in ['send', 'write', 'data', 'read', 'recv', 'channel']):
            print("      Found method: %s" % method_name)

    # Attempt raw data send if available
    # 0x92 sub=0x02 prop=0x32 val=0x00
    nvs_write_cmd = struct.pack('<BBI', 0x92, 0x02, 0x32) + b'\x00'
    # 0x93 (JAVADIAG_DUMP)
    jd_enter = b'\x93\x00\x00\x00'

    for payload, label in [(jd_enter, '0x93 enter'), (nvs_write_cmd, '0x92 write')]:
        for send_method in ['Send', 'SendData', 'Write', 'WriteData', 'SendPacket']:
            try:
                result = getattr(mgr, send_method)(payload)
                print("      %s(%s) = %s" % (send_method, label, result))
            except AttributeError:
                pass
            except Exception as e:
                print("      %s(%s): %s" % (send_method, label, e))


# ---- CFP COM Interface (direct NVS) ----

def strategy_a2_cfp():
    """Try BBCFPCOMLib — the Configuration Protocol COM interface.

    cfp.exe uses this for NVS operations (NVRAM protocol):
    GET_PERSIST_DATA, STORE_NVRAM_RECORD, GET_NVSIG_RTAS_CHALLENGE, etc.
    """
    try:
        import win32com.client
        import pythoncom
    except ImportError:
        return False

    pythoncom.CoInitialize()

    cfp_progids = [
        'BBCFPCOMLib.BBCfpCom',
        'BBCFPCOMLib.BbCfpCom',
        'BBCFPCOMLib.BBCfp',
        'BBCfpCom.BBCfpCom',
    ]

    cfp = None
    for pid in cfp_progids:
        try:
            cfp = win32com.client.Dispatch(pid)
            print("  CFP COM created: %s" % pid)
            break
        except:
            pass

    if cfp is None:
        print("  No CFP COM object found")
        pythoncom.CoUninitialize()
        return False

    # List CFP methods
    print("  CFP methods:")
    try:
        attrs = [a for a in dir(cfp) if not a.startswith('_')]
        for a in attrs:
            print("    %s" % a)
    except:
        pass

    # Try CFP operations
    for method_name in [
        'GetPersistData', 'GetDeviceInfo', 'ReadNVS', 'WriteNVS',
        'StoreNvramRecord', 'GetNvsigRtasChallenge',
        'Info', 'Open', 'Connect',
    ]:
        try:
            result = getattr(cfp, method_name)()
            print("    %s() = %s" % (method_name, repr(result)[:100]))
        except AttributeError:
            pass
        except Exception as e:
            print("    %s(): %s" % (method_name, e))

    pythoncom.CoUninitialize()
    return True


# ---- Strategy B: USBPcap ----

def strategy_b_usbpcap():
    """Guide user through USBPcap capture of BbDevMgr traffic."""
    print("""
=== Strategy B: USBPcap Capture ===

If BbDevMgr COM doesn't work directly, we can capture the wire format.

1. Install USBPcap: https://desowin.org/usbpcap/
   (Or use Wireshark which bundles USBPcap)

2. Connect the BB 9900

3. Find the USB root hub:
   Open cmd as Administrator:
     USBPcapCMD.exe
   It lists root hubs. Find the one with "BlackBerry" under it.

4. Start capture on that hub:
     USBPcapCMD.exe -d "\\\\?\\USBPcap1" -o bb_capture.pcapng

   Or in Wireshark: Capture > USBPcap > select the right hub

5. While capturing, run BB Desktop Manager or BbDevMgr.exe directly:
     - Open Desktop Manager, let it detect the device
     - Or run this script's COM strategy (it'll attempt channel open)
     - Or run cfp.exe if you have it

6. Stop capture after a few seconds

7. Copy bb_capture.pcapng to Linux for analysis

The capture will reveal:
  - Exact BbDevMgr packet framing (header before opcodes)
  - AUTH_CHALLENGE content format
  - Which channel name Desktop Manager uses
  - Full NVS read/write wire format (if cfp.exe is used)
""")

    # Try to run USBPcap capture programmatically
    usbpcap = None
    for path in [
        r'C:\Program Files\USBPcap\USBPcapCMD.exe',
        r'C:\Program Files (x86)\USBPcap\USBPcapCMD.exe',
    ]:
        if os.path.isfile(path):
            usbpcap = path
            break

    if usbpcap:
        print("Found USBPcap at: %s" % usbpcap)
        print("Listing USB root hubs...\n")
        try:
            result = subprocess.run([usbpcap], capture_output=True, text=True, timeout=10)
            print(result.stdout)
        except Exception as e:
            print("  Error listing hubs: %s" % e)
    else:
        print("USBPcap not found. Install from https://desowin.org/usbpcap/")


# ---- Strategy C: pyusb raw (corrected from Linux findings) ----

def strategy_c_raw_usb():
    """Raw USB approach — informed by all Linux findings.

    This tries the BbDevMgr ChannelPacket format on the \MAIN pipe,
    which on Windows maps to PID 0x8001 (RIM_JavaLoader is PID 0x8004).

    Key insight: on Windows, PID 0x8001 is the BbDevMgr device path.
    The \MAIN pipe via RimUsb.sys translates to bulk EP on PID 0x8001.
    """
    try:
        import usb.core, usb.util
    except ImportError:
        print("  pyusb not installed. Run: pip install pyusb")
        return False

    # Try PID 0x8001 (BbDevMgr device) AND 0x8004 (charging/data)
    for pid, label in [(0x8001, 'BbDevMgr'), (0x8004, 'Data')]:
        dev = usb.core.find(idVendor=0x0FCA, idProduct=pid)
        if dev is None:
            print("  PID 0x%04x (%s): not found" % (pid, label))
            continue

        print("  PID 0x%04x (%s): found!" % (pid, label))
        print("  Manufacturer: %s" % (dev.manufacturer or '?'))
        print("  Product: %s" % (dev.product or '?'))

        # List interfaces and endpoints
        try:
            cfg = dev.get_active_configuration()
            for intf in cfg:
                print("    Interface %d: class=0x%02x" % (intf.bInterfaceNumber, intf.bInterfaceClass))
                for ep in intf:
                    print("      EP 0x%02x: %s, maxPacket=%d" % (
                        ep.bEndpointAddress,
                        'IN' if ep.bEndpointAddress & 0x80 else 'OUT',
                        ep.wMaxPacketSize))
        except Exception as e:
            print("    Config error: %s" % e)
            print("    (May need Zadig: install WinUSB driver for this device)")

    return True


# ---- Main ----

def main():
    print("BB 9900 NVS Property 0x32 Write Tool — Windows")
    print("=" * 50)
    print("Target: Set NVS property 0x32 = 0 (signing bypass)")
    print()

    # Strategy A: COM
    print("=== Strategy A: BbDevMgr COM Interface ===\n")
    strategy_a_com()

    # Strategy A2: CFP COM
    print("\n=== Strategy A2: CFP COM Interface ===\n")
    strategy_a2_cfp()

    # Strategy B: USBPcap instructions
    print("\n=== Strategy B: USBPcap Capture ===")
    strategy_b_usbpcap()

    # Strategy C: Raw USB (informed by Linux findings)
    print("\n=== Strategy C: Raw USB (pyusb) ===\n")
    strategy_c_raw_usb()

    print("""
=== Summary ===

If none of the above worked automatically:

1. BEST: Capture BbDevMgr traffic with USBPcap/Wireshark
   Then copy the .pcapng to Linux for protocol analysis.
   This gives us the exact wire format for all BbDevMgr operations.

2. ALTERNATIVE: Try the Volume Backdoor (no USB needed):
   D,U,D,U,D on volume keys → type 'H' → type 'BORKV' → type 'UIBDU'
   This is a physical keyboard sequence, ungated by signing.

3. MANUAL: If BB Desktop Software is installed, check:
   C:\\Program Files (x86)\\Research In Motion\\BlackBerry Desktop Software\\
   for BbDevMgr.exe, cfp.exe, or other tools.
   Run them manually while USBPcap captures.
""")


if __name__ == '__main__':
    main()
