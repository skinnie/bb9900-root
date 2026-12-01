#!/usr/bin/env python3 -Iu
"""Patch net_rim_crypto.cod to replace expired root CAs with modern ones.

Strategy: in-place replacement — replace expired DER cert blobs in sub-.cod files
with modern ones of equal or smaller size (zero-padded). Update the LE16 size field
in the bytecode gap preceding each replaced cert.

The signing section (RCI/RCR/RRT hashes) will be invalidated, but unsigned .cod
modules load with warnings on BB OS 7.

Usage:
    python3 bb9900_patch_certs.py [--dry-run]

Reads:  cert_dump/modules/net_rim_crypto.cod (original JAR)
        cert_dump/modern_certs/*.cer (new DER certs)
Writes: cert_dump/modules/net_rim_crypto_patched.cod (patched JAR)
"""

import os, sys, struct, zipfile, io, shutil, subprocess, tempfile

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'cert_dump')
ORIG_JAR = os.path.join(BASE, 'modules', 'net_rim_crypto.cod')
MODERN_DIR = os.path.join(BASE, 'modern_certs')
OUT_JAR = os.path.join(BASE, 'modules', 'net_rim_crypto_patched.cod')

CERT_SUBCODS = ['-6', '-7', '-8', '-9']


def find_certs(data):
    """Find all DER X.509 certs in a .cod data section.
    Returns list of (offset, length) tuples."""
    certs = []
    pos = 0
    while pos < len(data) - 4:
        if data[pos] == 0x30 and data[pos + 1] == 0x82:
            cert_len = (data[pos + 2] << 8) | data[pos + 3]
            total = cert_len + 4
            if 200 < total < 10000 and pos + total <= len(data):
                if data[pos + 4] == 0x30 and data[pos + 5] == 0x82:
                    certs.append((pos, total))
                    pos += total
                    continue
        pos += 1
    return certs


def find_size_field(data, cert_offset):
    """Find the LE16 size field + 04 d0 marker before a cert.
    The gap always ends with [size_LE16][04][d0] immediately before the cert.
    Returns offset of the LE16 size field, or None."""
    if cert_offset >= 4 and data[cert_offset - 2] == 0x04 and data[cert_offset - 1] == 0xd0:
        return cert_offset - 4
    return None


def cert_cn(der_data):
    """Extract CN from a DER cert using openssl."""
    try:
        r = subprocess.run(
            ['openssl', 'x509', '-inform', 'DER', '-noout', '-subject'],
            input=der_data, capture_output=True, timeout=5
        )
        line = r.stdout.decode('ascii', errors='replace').strip()
        if 'CN =' in line:
            return line.split('CN =')[-1].strip().split(',')[0].strip()
        return line[:60]
    except Exception:
        return '?'


def cert_expired(der_data):
    """Check if a DER cert is expired."""
    try:
        r = subprocess.run(
            ['openssl', 'x509', '-inform', 'DER', '-noout', '-checkend', '0'],
            input=der_data, capture_output=True, timeout=5
        )
        return r.returncode != 0
    except Exception:
        return False


def load_modern_certs():
    """Load all modern root CA .cer files."""
    certs = []
    for f in sorted(os.listdir(MODERN_DIR)):
        if f.endswith('.cer'):
            path = os.path.join(MODERN_DIR, f)
            data = open(path, 'rb').read()
            certs.append((f, data, len(data)))
    return certs


def match_certs(expired_slots, modern_certs):
    """Match modern certs to expired cert slots, largest first."""
    modern_sorted = sorted(modern_certs, key=lambda x: x[2], reverse=True)
    avail = list(expired_slots)
    matches = []

    for name, data, sz in modern_sorted:
        best_idx = None
        best_waste = 999999
        for i, (subcod, cert_off, slot_sz, _cn) in enumerate(avail):
            if slot_sz >= sz and (slot_sz - sz) < best_waste:
                best_idx = i
                best_waste = slot_sz - sz
        if best_idx is not None:
            slot = avail.pop(best_idx)
            matches.append((name, data, sz, slot))

    return matches


def patch_subcod(subcod_data, replacements):
    """Apply cert replacements to a sub-.cod file.
    replacements: list of (cert_offset, old_size, new_der_data)
    Returns patched data."""
    data = bytearray(subcod_data)

    for cert_off, old_sz, new_der in replacements:
        new_sz = len(new_der)
        assert new_sz <= old_sz, f"New cert {new_sz}B > slot {old_sz}B"

        padded = new_der + b'\x00' * (old_sz - new_sz)
        data[cert_off:cert_off + old_sz] = padded

        size_pos = find_size_field(bytes(data), cert_off)
        if size_pos is not None:
            struct.pack_into('<H', data, size_pos, new_sz)
        else:
            print(f"  WARNING: size field not found for cert at 0x{cert_off:x}")

    return bytes(data)


def main():
    dry_run = '--dry-run' in sys.argv

    if not os.path.exists(ORIG_JAR):
        print(f"ERROR: {ORIG_JAR} not found")
        return 1

    modern_certs = load_modern_certs()
    print(f"Loaded {len(modern_certs)} modern root CAs")

    with zipfile.ZipFile(ORIG_JAR, 'r') as zf:
        entries = zf.namelist()
        entry_data = {}
        for name in entries:
            entry_data[name] = zf.read(name)

    expired_slots = []

    for suffix in CERT_SUBCODS:
        entry_name = f'net_rim_crypto{suffix}.cod'
        if entry_name not in entry_data:
            print(f"  {entry_name}: not in JAR, skipping")
            continue

        data = entry_data[entry_name]
        certs = find_certs(data)

        for cert_off, cert_sz in certs:
            der = data[cert_off:cert_off + cert_sz]
            if cert_expired(der):
                cn = cert_cn(der)
                expired_slots.append((entry_name, cert_off, cert_sz, cn))

    print(f"\nFound {len(expired_slots)} expired cert slots across {len(CERT_SUBCODS)} sub-.cod files")

    matches = match_certs(expired_slots, modern_certs)
    print(f"Matched {len(matches)} modern certs to expired slots\n")

    if not matches:
        print("Nothing to patch")
        return 0

    by_subcod = {}
    for name, new_der, new_sz, (subcod, cert_off, old_sz, old_cn) in matches:
        new_cn = cert_cn(new_der)
        pad = old_sz - new_sz
        print(f"  {subcod}@0x{cert_off:04x}: {old_cn[:35]:35s} ({old_sz}B) -> {new_cn[:35]:35s} ({new_sz}B, pad {pad})")
        if subcod not in by_subcod:
            by_subcod[subcod] = []
        by_subcod[subcod].append((cert_off, old_sz, new_der))

    if dry_run:
        print("\n--dry-run: not writing output")
        return 0

    for subcod, replacements in by_subcod.items():
        orig_data = entry_data[subcod]
        patched = patch_subcod(orig_data, replacements)
        assert len(patched) == len(orig_data), \
            f"{subcod}: size changed from {len(orig_data)} to {len(patched)}"
        entry_data[subcod] = patched
        print(f"\n  Patched {subcod}: {len(replacements)} certs replaced")

    # In-place ZIP patching: copy the original JAR byte-for-byte,
    # then overwrite only the modified sub-.cod data + CRC fields.
    # This preserves the exact ZIP structure that bjavaloader expects.
    jar_data = bytearray(open(ORIG_JAR, 'rb').read())

    # Parse ZIP local file headers to find data offsets
    zip_entries = {}
    pos = 0
    while pos < len(jar_data) - 4:
        if jar_data[pos:pos + 4] == b'PK\x03\x04':
            namelen = struct.unpack_from('<H', jar_data, pos + 26)[0]
            extralen = struct.unpack_from('<H', jar_data, pos + 28)[0]
            name = jar_data[pos + 30:pos + 30 + namelen].decode('ascii')
            data_start = pos + 30 + namelen + extralen
            compsize = struct.unpack_from('<I', jar_data, pos + 18)[0]
            zip_entries[name] = {
                'data_off': data_start, 'size': compsize,
                'local_crc_off': pos + 14
            }
            pos = data_start + compsize
        else:
            pos += 1

    # Find central directory CRC offsets
    pos = 0
    while pos < len(jar_data) - 4:
        if jar_data[pos:pos + 4] == b'PK\x01\x02':
            namelen = struct.unpack_from('<H', jar_data, pos + 28)[0]
            name = jar_data[pos + 46:pos + 46 + namelen].decode('ascii')
            if name in zip_entries:
                zip_entries[name]['cd_crc_off'] = pos + 16
            extralen = struct.unpack_from('<H', jar_data, pos + 30)[0]
            commentlen = struct.unpack_from('<H', jar_data, pos + 32)[0]
            pos += 46 + namelen + extralen + commentlen
        elif jar_data[pos:pos + 4] == b'PK\x05\x06':
            break
        else:
            pos += 1

    import binascii
    for subcod_name, patched_data in entry_data.items():
        if subcod_name not in by_subcod:
            continue
        ze = zip_entries[subcod_name]
        assert len(patched_data) == ze['size'], \
            f"{subcod_name}: patched size {len(patched_data)} != zip entry {ze['size']}"
        jar_data[ze['data_off']:ze['data_off'] + ze['size']] = patched_data
        new_crc = binascii.crc32(patched_data) & 0xFFFFFFFF
        struct.pack_into('<I', jar_data, ze['local_crc_off'], new_crc)
        if 'cd_crc_off' in ze:
            struct.pack_into('<I', jar_data, ze['cd_crc_off'], new_crc)

    with open(OUT_JAR, 'wb') as f:
        f.write(jar_data)
    print(f"\nPatched JAR written to {OUT_JAR}")
    print(f"  Original: {os.path.getsize(ORIG_JAR)} bytes")
    print(f"  Patched:  {os.path.getsize(OUT_JAR)} bytes")

    with zipfile.ZipFile(OUT_JAR, 'r') as zf:
        for suffix in CERT_SUBCODS:
            entry = f'net_rim_crypto{suffix}.cod'
            if entry not in [e for e in zf.namelist()]:
                continue
            data = zf.read(entry)
            certs = find_certs(data)
            n_expired = sum(1 for off, sz in certs if cert_expired(data[off:off + sz]))
            n_valid = sum(1 for off, sz in certs if not cert_expired(data[off:off + sz]))
            print(f"  {entry}: {n_valid} valid, {n_expired} expired ({len(certs)} total)")

    print("\nTo install on the BB 9900:")
    print("  1. bjavaloader erase net_rim_crypto")
    print("  2. bjavaloader load %s" % OUT_JAR)
    print("  3. Reboot the device")

    return 0


if __name__ == '__main__':
    sys.exit(main() or 0)
