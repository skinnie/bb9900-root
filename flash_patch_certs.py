#!/usr/bin/env python3 -Iu
"""Flash-patch BB 9900 for full HTTPS — the "everything just works" approach.

Strategy:
  1. Patch Ce_CodeSigning_verify via dload (NAND write) to always return 1
  2. After reboot, load patched net_rim_crypto.cod via bjavaloader
     (now passes because code signing is bypassed)
  3. All apps get full HTTPS with modern root CAs

Prerequisites:
  - BB 9900 in download mode (05C6:9008) for step 1
  - BB 9900 in normal mode (0FCA:8004) for step 2
  - net_rim_crypto_patched.cod built (bb9900_patch_certs.py)
  - sudo for dload USB access

Usage:
    # Step 1: Patch code signing (device must be in download mode)
    sudo python3 flash_patch_certs.py patch

    # Step 2: After reboot, load patched certs (device in normal mode)
    python3 flash_patch_certs.py load

    # Combined: verify patch status
    sudo python3 flash_patch_certs.py status

    # Undo: restore original code signing
    sudo python3 flash_patch_certs.py unpatch
"""

import os, sys, subprocess, time

HERE = os.path.dirname(os.path.abspath(__file__))
DLOAD = os.path.join(HERE, 'dload_tool.py')
BJAVA = os.path.expanduser('~/bin/bjavaloader')
PATCHED_COD = os.path.join(HERE, 'cert_dump', 'modules', 'net_rim_crypto_patched.cod')
ORIG_COD = os.path.join(HERE, 'cert_dump', 'modules', 'net_rim_crypto.cod')


def usb_reset():
    try:
        subprocess.run([sys.executable, '-Ic',
            "import usb.core; d=usb.core.find(idVendor=0x0fca); d and d.reset()"],
            timeout=5, capture_output=True)
    except Exception:
        pass
    time.sleep(5)


def wait_normal_mode(timeout=180):
    """Wait for BB to appear in normal mode (0fca:8004)."""
    print("Waiting for BB 9900 to boot (up to %ds)..." % timeout)
    start = time.time()
    while time.time() - start < timeout:
        r = subprocess.run(['lsusb'], capture_output=True, text=True)
        if '0fca' in r.stdout:
            print("Device found in normal mode")
            time.sleep(5)
            return True
        time.sleep(3)
        print(".", end='', flush=True)
    print("\nTimeout waiting for device")
    return False


def cmd_patch():
    """Patch Ce_CodeSigning_verify to always return 1."""
    print("=== Step 1: Patch Code Signing ===")
    print("")
    print("The device must be in download mode (05C6:9008).")
    print("To enter download mode:")
    print("  1. Power off the BB 9900")
    print("  2. Hold both volume buttons + power")
    print("  3. Wait for the USB icon on screen")
    print("")

    r = subprocess.run(['lsusb'], capture_output=True, text=True)
    if '05c6:9008' not in r.stdout.lower():
        print("ERROR: Device not in download mode (05C6:9008 not found)")
        print("Current USB devices:")
        for line in r.stdout.strip().split('\n'):
            if '0fca' in line.lower() or '05c6' in line.lower():
                print("  " + line)
        return False

    print("Device found in download mode. Patching...")
    result = subprocess.run(
        [sys.executable, DLOAD, 'patch_codesign'],
        capture_output=True, text=True, timeout=30)
    print(result.stdout)
    if result.returncode != 0:
        print("STDERR:", result.stderr)
        return False

    print("")
    print("Verifying patch...")
    result = subprocess.run(
        [sys.executable, DLOAD, 'verify_codesign'],
        capture_output=True, text=True, timeout=30)
    print(result.stdout)

    print("")
    print("Resetting device to boot with patched code signing...")
    subprocess.run(
        [sys.executable, DLOAD, 'reset'],
        capture_output=True, text=True, timeout=10)

    print("")
    print("PATCH APPLIED. The device is rebooting.")
    print("After it boots, run: python3 flash_patch_certs.py load")
    return True


def cmd_load():
    """Load patched net_rim_crypto.cod (after code signing patch)."""
    print("=== Step 2: Load Patched Certificates ===")
    print("")

    if not os.path.exists(PATCHED_COD):
        print("ERROR: %s not found" % PATCHED_COD)
        print("Run bb9900_patch_certs.py first to build it")
        return False

    r = subprocess.run(['lsusb'], capture_output=True, text=True)
    if '0fca' not in r.stdout:
        print("Device not found. Waiting for boot...")
        if not wait_normal_mode():
            return False

    print("Erasing original net_rim_crypto module...")
    usb_reset()
    result = subprocess.run(
        [BJAVA, 'erase', '-m', 'net_rim_crypto'],
        capture_output=True, text=True, timeout=120)
    print(result.stdout)
    if result.returncode != 0:
        print("Erase output:", result.stderr)

    print("Waiting for device to process erase...")
    time.sleep(10)
    usb_reset()

    if not wait_normal_mode(180):
        return False

    print("Loading patched net_rim_crypto.cod...")
    usb_reset()
    result = subprocess.run(
        [BJAVA, 'load', PATCHED_COD],
        capture_output=True, text=True, timeout=120)
    print(result.stdout)
    if result.returncode != 0:
        print("Load error:", result.stderr)
        return False

    print("")
    print("=== SUCCESS ===")
    print("Patched net_rim_crypto loaded with 16 modern root CAs.")
    print("The device will reboot. After boot, HTTPS should work with:")
    print("  - Let's Encrypt (ISRG Root X1, X2)")
    print("  - DigiCert Global Root G2")
    print("  - Amazon Root CA 1, 3, 4")
    print("  - Google GTS Root R3, R4")
    print("  - Microsoft RSA + ECC 2017")
    print("  - USERTrust RSA + ECC")
    print("  - GlobalSign Root E46")
    print("  - SSL.com Root RSA")
    print("  - Certum Trusted Root CA")
    print("  - Telia Root CA v2")
    return True


def cmd_status():
    """Check code signing patch status."""
    r = subprocess.run(['lsusb'], capture_output=True, text=True)
    if '05c6:9008' in r.stdout.lower():
        print("Device in DOWNLOAD mode (05C6:9008)")
        result = subprocess.run(
            [sys.executable, DLOAD, 'verify_codesign'],
            capture_output=True, text=True, timeout=30)
        print(result.stdout)
    elif '0fca' in r.stdout:
        print("Device in NORMAL mode (0FCA:8004)")
        print("Cannot check code signing status from normal mode.")
        print("Enter download mode to verify.")
    else:
        print("No BB device found on USB")


def cmd_unpatch():
    """Restore original code signing verification."""
    print("=== Restore Original Code Signing ===")

    r = subprocess.run(['lsusb'], capture_output=True, text=True)
    if '05c6:9008' not in r.stdout.lower():
        print("ERROR: Device must be in download mode (05C6:9008)")
        return False

    # Read current state
    result = subprocess.run(
        [sys.executable, DLOAD, 'verify_codesign'],
        capture_output=True, text=True, timeout=30)
    print(result.stdout)

    if 'ORIGINAL' in result.stdout:
        print("Already original — nothing to do")
        return True

    print("Restoring original Ce_CodeSigning_verify...")
    # Write back original bytes
    orig_hex = 'ff4f2de95ddf4de2'
    result = subprocess.run(
        [sys.executable, DLOAD, 'nand_write', '0x401ADCB4', orig_hex],
        capture_output=True, text=True, timeout=30)
    print(result.stdout)

    # Also restore the 4 rejection returns
    patches = [
        ('0x401AE04C', '0000a0e3'),
        ('0x401AE0DC', '0000a0e3'),
        ('0x401AE128', '0000a0e3'),
        ('0x401AE1F4', '0000a0e3'),
    ]
    for addr, data in patches:
        result = subprocess.run(
            [sys.executable, DLOAD, 'nand_write', addr, data],
            capture_output=True, text=True, timeout=30)

    # Verify
    result = subprocess.run(
        [sys.executable, DLOAD, 'verify_codesign'],
        capture_output=True, text=True, timeout=30)
    print(result.stdout)

    # Also need to restore original net_rim_crypto
    print("\nAfter reboot, also restore original net_rim_crypto:")
    print("  bjavaloader erase -m net_rim_crypto")
    print("  bjavaloader load %s" % ORIG_COD)
    return True


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return

    cmd = sys.argv[1]
    if cmd == 'patch':
        cmd_patch()
    elif cmd == 'load':
        cmd_load()
    elif cmd == 'status':
        cmd_status()
    elif cmd == 'unpatch':
        cmd_unpatch()
    else:
        print("Unknown command: %s" % cmd)
        print("Commands: patch, load, status, unpatch")


if __name__ == '__main__':
    main()
