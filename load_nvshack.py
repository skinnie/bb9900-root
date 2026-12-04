#!/usr/bin/env python3 -Iu
"""Load nvshack.cod onto the BB 9900 via JavaLoader protocol.

JavaLoader uses the Desktop channel protocol, then opens a JavaLoader socket.
Barry's javaloader tool does this with JavaLoader::Open() which:
1. Opens Desktop mode (same as our desktop_db_write.py negotiation)
2. Opens socket with channel code 0x00041000 (JavaLoader)
3. Sends JL commands to load the COD

JL commands for loading:
  0x0E = START_STREAM (begin module load)
  0x0F = DATA (send data chunks)
  0x10 = END_STREAM (finish module load)
  0x11 = COD_INFO (optional, metadata)

Actually, the simplest approach: use Barry's javaloader binary directly.
"""
import subprocess, sys, os

NVSHACK_COD = "/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/nvshack/out/nvshack.cod"

if not os.path.exists(NVSHACK_COD):
    print("ERROR: %s not found" % NVSHACK_COD)
    sys.exit(1)

print("Loading nvshack.cod onto BB 9900...", flush=True)
print("COD: %s (%d bytes)" % (NVSHACK_COD, os.path.getsize(NVSHACK_COD)), flush=True)

# Try Barry's javaloader first
javaloader = None
for path in [
    "/home/skinnie/.local/share/bb-timesync/barry-build/barry/tools/bjavaloader",
    "/usr/local/bin/bjavaloader",
    "/usr/bin/bjavaloader",
]:
    if os.path.exists(path):
        javaloader = path
        break

if not javaloader:
    # Search for it
    import shutil
    javaloader = shutil.which("bjavaloader")

if javaloader:
    print("Using barry javaloader: %s" % javaloader, flush=True)

    # First check if nvshack is already loaded
    print("\n--- Checking installed modules ---", flush=True)
    result = subprocess.run([javaloader, "dir"], capture_output=True, text=True, timeout=30)
    if result.returncode == 0:
        lines = result.stdout.splitlines()
        found = False
        for line in lines:
            if 'nvshack' in line.lower():
                print("  FOUND: %s" % line, flush=True)
                found = True
        if found:
            print("\nnvshack is already loaded! Just open it on the device.", flush=True)
            print("Look for it in: All Apps (swipe down on home screen)", flush=True)
            sys.exit(0)
        else:
            print("  nvshack not found in module list", flush=True)
    else:
        print("  dir command failed: %s" % result.stderr.strip(), flush=True)

    # Load it
    print("\n--- Loading nvshack.cod ---", flush=True)
    result = subprocess.run([javaloader, "load", NVSHACK_COD],
                          capture_output=True, text=True, timeout=60)
    print("stdout: %s" % result.stdout.strip(), flush=True)
    print("stderr: %s" % result.stderr.strip(), flush=True)
    print("rc: %d" % result.returncode, flush=True)

    if result.returncode == 0:
        print("\nSUCCESS! nvshack loaded.", flush=True)
        print("On the device:", flush=True)
        print("  1. The device may restart or show 'Loading modules'", flush=True)
        print("  2. Open All Apps", flush=True)
        print("  3. Find 'nvshack' and tap it", flush=True)
        print("  4. Tell me what it shows on screen", flush=True)
    else:
        print("\nFAILED to load. Trying alternative...", flush=True)
else:
    print("Barry javaloader not found, using raw protocol...", flush=True)
    print("TODO: implement raw JL load protocol", flush=True)
    # For now, just check if it's installed
    print("\nPlease try loading manually:", flush=True)
    print("  bjavaloader load %s" % NVSHACK_COD, flush=True)
