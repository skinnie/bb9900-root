#!/usr/bin/env python3
"""1098 net_rim_crypto-10 fixup-table resolver (offline, read-only).

Uses the project's authoritative coddec build to parse the COD, then extracts the
routine-fixup member tables so we know which `01ffff` invokevirtual placeholders bind
to which methods (DataBuffer readByte/read/readFully/write...). This is the ground truth
for relocating / registering the DataBuffer I/O calls that cave_ske and clientKeyExchange need.

COD fixup-table format (verified from coddec DataSection.java / FixupTableEntry.java /
MemberRef.java / StructuredInputStream.java; 7.1.0.1098 crypto-10 is *version6*):
  three routine-fixup tables in read order: routineFixups(70), staticRoutineFixups(58),
  virtualRoutineFixups(183). Each:  short count; then per member:
    AdvancedMemberRef = 8 bytes = u16 classRef, u16 nameId, u16 typeList, u16 advTypeList
    FixupTableEntry (use-site list):
      non-aliased: u16 k;  k * u16 code-offset
      aliased    : varint byteLen;  delta-coded varint offsets (readUnsignedShort1 = LEB128,
                   7 data bits/byte, 0x80 = continue; _endiansFlag picks bit order)
  Plain MemberRef (6 bytes) is used for the non-routine fixup tables (classData/fields...).

Mechanism consequence (verified):
  * invokestatic_lib / invokespecial_lib / new_lib carry REAL resolved tokens -> RELOCATABLE
    (cave_ext writers use TLSNoCopyByteArrayOutputStream.writeShort=0x7112 / writeByte=0x712c;
     EC object calls use the V7 mod3/mod7 tokens). Emit directly into a cave.
  * plain invokevirtual to an imported class (DataBuffer read/write) is encoded `01 ffff <argc>`
    and resolved at load time from the virtualRoutineFixups use-site list -> NOT relocatable as
    copied bytes (a new cave offset is not in any member's use-site list). The 1098 SKE DH arm
    (0x25d0..) reads ONLY via `01ffff01/02`; there is no _lib/static read helper to reuse.
    => to run DataBuffer reads from a cave, register the cave's call-site offsets under the right
       member (readByte/read/readFully) in virtualRoutineFixups (a data-section patch that grows
       that member's use-site list; the loader then fills the ffff exactly like a native site).

Usage: python3 fixup_resolve_1098.py [path/to/net_rim_crypto-10.cod]
"""
import json, os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CODDEC_CP = "/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec/build"
CODDEC_MAIN = "net.rim.tools.a.coddec"
DEFAULT_COD = ROOT / "crypto_orig_sibs" / "net_rim_crypto-10.cod"   # canonical original (not crypto_signed_patched)

IO_MEMBERS = {"readByte", "read", "readFully", "write", "writeByte", "getAvailable", "flush"}


def run_coddec(cod):
    java = "/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/dev-toolchain/jdk17/bin/java"
    if not os.path.exists(java):
        java = "java"
    out = subprocess.run([java, "-cp", CODDEC_CP, CODDEC_MAIN, str(cod)],
                         capture_output=True, text=True)
    return out.stdout, out.stderr


def parse_member_tables(stdout):
    lines = stdout.splitlines()
    tables, i = [], 0
    while i < len(lines):
        m = re.match(r"Read (\d+) members, each (\d+)bytes", lines[i])
        if m:
            n, sz, names, j = int(m.group(1)), int(m.group(2)), [], i + 1
            while j < len(lines) and len(names) < n:
                mm = re.match(r"member (.+)$", lines[j].strip())
                if mm:
                    names.append(mm.group(1))
                elif lines[j].startswith("Read ") or lines[j].startswith("----"):
                    break
                j += 1
            tables.append({"count": n, "elemsize": sz, "names": names, "at_line": i + 1})
            i = j
            continue
        i += 1
    return tables


def main():
    cod = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_COD
    stdout, stderr = run_coddec(cod)
    tables = parse_member_tables(stdout)
    vrt = next((t for t in tables if t["count"] == 183 and t["elemsize"] == 8), None)
    print(f"COD: {cod}")
    print(f"routine-fixup tables (8-byte AdvancedMemberRef, version6): "
          f"{[(t['count']) for t in tables if t['elemsize']==8][:3]} (routine/static/virtual)")
    if vrt:
        io = [(idx, nm) for idx, nm in enumerate(vrt["names"]) if nm in IO_MEMBERS]
        print(f"virtualRoutineFixups: {vrt['count']} members; DataBuffer I/O members "
              f"(member-index, name):")
        for idx, nm in io:
            print(f"    [{idx:3}] {nm}")
    print("\nEmission split: writers + EC calls = relocatable _lib (ready); DataBuffer reads = "
          "fixup-registration data patch (grow virtualRoutineFixups use-site list).")
    print("EC256R1 literal: ABSENT from crypto-10 pool -> data patch adds it to the identifier/"
          "string table; cave uses ldc @@EC256R1_LDC@@.")


if __name__ == "__main__":
    main()
