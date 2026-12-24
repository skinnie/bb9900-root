#!/usr/bin/env python3
"""tls342_layout_tool.py -- offline, read-only layout/relocation model for the
OS 7.1.0.342 ``net_rim_crypto-10`` module as stored in the chevka autoloader
payload.

Everything here is derived from:
  * the on-flash RIM .cod module descriptor found inside the payload, and
  * the coddec DataSection/ClassDefLocal/RoutineLocal/FixupTableEntry format
    (gmaps-bb/tools/coddec), cross-checked by running coddec on a rebuilt .cod.

The tool is READ-ONLY.  It never touches a device, the network, the tls342/
inputs, or /tmp/opencode.  It writes exactly one file, and only when you pass
``report --out <path>`` (intended: astra_out_js/tls342_layout_report.json).

Three coordinate spaces matter and are kept distinct throughout:

  CODE
    logical code offset  -- gap-removed; this is what classdef codestart/
                            codeend, routine tables and fixup targets use, and
                            what the runtime code image uses.  Size 0xd108.
    raw/flash code offset -- the flash byte stream interleaves a 0x1000 foreign
                            block at logical offset 0x0e6f that is NOT counted
                            in the descriptor's codeSize.
  DATA
    raw/file data offset  -- gap-included; this is what the .cod data section,
                            the classdef table, classref/identifier/typelist
                            and fixup offsets actually use.  Size 0x8fac, and
                            equals the descriptor's dataSize.
    logical data offset   -- gap-removed (the 0x3000 DataBytes block at raw
                            0x0b0c dropped); this is the runtime RAM image.
                            Size 0x5fac.
    runtime data address  -- logical data mapped at a loader-chosen base;
                            base = marker_runtime_addr - 0x0d8c.

See TLS342_LAYOUT_REVIEW.md for the narrative and the evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

# --------------------------------------------------------------------------
# Constants (payload geometry).  All confirmed against the on-flash descriptor.
# --------------------------------------------------------------------------
DEFAULT_PAYLOAD = Path(
    "/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/"
    "chevka_extract/chevka_payload.bin"
)

COD_HEADER_OFF = 0xB966ADC          # module descriptor (flashId 0xffffc0de)
CODE_START     = 0xB966B08          # == COD_HEADER_OFF + 44
CODE_SIZE      = 0xD108             # descriptor codeSize (LOGICAL, gap excluded)
CODE_GAP_OFF   = 0x0E6F             # logical code offset where flash inserts a
CODE_GAP_LEN   = 0x1000             #   0x1000 foreign block (not in codeSize)

DATA_START     = 0xE16CE6C
DATA_RAW_SIZE  = 0x8FAC             # descriptor dataSize (RAW, gap included)
DATA_GAP_OFF   = 0x0B0C             # raw data offset of the 0x3000 block that
DATA_GAP_LEN   = 0x3000             #   the runtime image drops
DATA_LOG_SIZE  = DATA_RAW_SIZE - DATA_GAP_LEN   # 0x5fac

TIMESTAMP      = 0x4F5BEE76
MARKER_LOG_OFF = 0x0D8C             # 'TLS:->F' marker, logical data offset
MARKER_RAW_OFF = MARKER_LOG_OFF + DATA_GAP_LEN  # 0x3d8c

# Expected hashes of the tls342/ logical artifacts (recorded 2026-12-23).
EXPECT_SHA256 = {
    "code": "367283cb1b517c65f267a0ebb554d4776e57d74a8cecbda70703b1e190ccc096",
    "data": "9edd22de5530ad08d0b8547c6861abd956ecf98e978cafac155adbdc14879ee8",
    "cod":  "b3f1b92b409c58a9a9a8ba5597ef8d4d70bb0170c4e613eaf01a5f64129bee50",
}

# IdDecoding.decodeChars, verbatim from coddec vm/IdDecoding.java.
DECODE = [
    "", "in", "et", "it", "init", "init>", "de", "ce", "get", "cl",
    "<init>", "er", "re", "<cl", "<clinit>", "im", "on", "at", "vi", "en",
    "vice", "rim", "net", "device", "ap", "or", "api", "st", "ion", "pt",
    "set", "al", "ro", "an", "ec", "ed", "$", "ad", "St", "th",
    "In", "ss", "ert", "Pro", "am", "ry", ".", "ord", "0", "1",
    "2", "3", "4", "5", "6", "7", "8", "9", "ata", "em",
    "<", "rypt", ">", "ut", "ar", "A", "B", "C", "D", "E",
    "F", "G", "H", "I", "J", "K", "L", "M", "N", "O",
    "P", "Q", "R", "S", "T", "U", "V", "W", "X", "Y",
    "Z", "co", "pert", "ic", "crypt", "_", "us", "a", "b", "c",
    "d", "e", "f", "g", "h", "i", "j", "k", "l", "m",
    "n", "o", "p", "q", "r", "s", "t", "u", "v", "w",
    "x", "y", "z", "Propert", "Property", "ey", "le", "Data", "va", "se",
    "ate", "ava", "ing", "Rec", "Val", "java", "ption", "oc", "ent", "el",
    "ang", "io", "id", "um", "rit", "crypto", "yst", "ystem", "Ex", "Record",
    "ch", "Exce", "Exception", "read", "is", "gth", "ort", "ength", "ist", "int",
    "Re", "Key", "un", "mp", "writ", "write", "Co", "la", "By", "Length",
    "ui", "gr", "ress", "ac", "ur", "gram", "to", "ig", "Fi", "add",
    "ex", "dex", "Datagram", "PropertyVal", "Ch", "iv", "Index", "ring", "ont", "od",
    "eld", "Field", "String", "ase", "ation", "ect", "ll", "Of", "ocus", "ag",
    "List", "end", "Ad", "cld", "cldc", "lic", "ra", "up", "comp", "rec",
    "ran", "record", "Focus", "ow", "rans", "ext", "te", "ew", "getP", "il",
    "ener", "umb", "op", "iz", "getM", "lang", "system", "System", "base", "age",
    "der", "ip", "No", "He", "key", "Listener", "ize", "ub", "thumb", "Up",
    "Stre", "Id", "pa", "Stream", "open", "ess", "Stat", "out", "ange", "send",
    "port", "idth", "essage", "ition", "ime", "\377",
]

# Data-section mini-header (addClassRefs): u16 fields at these data-section
# (raw) relative offsets.  Order matters for table-boundary derivation.
MINI_HEADER = [
    ("initStaticData",        10),
    ("strings_l",             12),
    ("typeLists",             14),
    ("interfaceRefs",         16),
    ("classRefs",             18),
    ("routineFixups",         20),
    ("staticRoutineFixups",   22),
    ("virtualRoutineFixups",  24),
    ("classCodeFixups",       26),
    ("classDataFixups",       28),  # aliases mode: unrelated value
    ("fieldsFixups",          30),
    ("localFieldsFixups",     32),
    ("staticFieldsFixups",    34),
    ("moduleOrNative",        36),
]

TLS_KEY_CLASSES = [
    "TLSHandshakeProtocol", "TLSPRF", "TLSP_hash",
    "TLSRecordProtocol", "TLS10Connection",
]


# --------------------------------------------------------------------------
# Low-level helpers
# --------------------------------------------------------------------------
def _u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def _i16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<h", buf, off)[0]


def _uvarint(buf: bytes, pos: int) -> tuple[int, int]:
    """coddec readUnsignedShort1: LE 7-bit continuation varint (2 real bytes)."""
    i = j = 0
    while True:
        k = buf[pos]
        pos += 1
        i = ((k & 0x7F) << j) + i
        j += 7
        if (k & 0x80) == 0:
            break
    return i & 0xFFFF, pos


def decode_identifier(data: bytes, off: int) -> str:
    """Decode a DataBytes identifier at raw data offset ``off``."""
    out = []
    i = off
    while True:
        b = data[i]
        if b == 0:
            break
        if b == 0xFF:          # literal-escape: next byte is the raw char
            i += 1
            out.append(chr(data[i]))
        else:
            out.append(DECODE[b])
        i += 1
    return "".join(out)


# --------------------------------------------------------------------------
# Coordinate translations
# --------------------------------------------------------------------------
def code_logical_to_raw(off: int) -> int:
    return off if off < CODE_GAP_OFF else off + CODE_GAP_LEN


def code_raw_to_logical(off: int):
    if off < CODE_GAP_OFF:
        return off
    if off >= CODE_GAP_OFF + CODE_GAP_LEN:
        return off - CODE_GAP_LEN
    return None  # inside the interleaved foreign block


def data_raw_to_logical(off: int):
    if off < DATA_GAP_OFF:
        return off
    if off >= DATA_GAP_OFF + DATA_GAP_LEN:
        return off - DATA_GAP_LEN
    return None  # inside the dropped DataBytes block


def data_logical_to_raw(off: int) -> int:
    return off if off < DATA_GAP_OFF else off + DATA_GAP_LEN


def data_logical_to_runtime(off: int, runtime_base: int) -> int:
    return runtime_base + off


# --------------------------------------------------------------------------
# The module model
# --------------------------------------------------------------------------
class Tls342Layout:
    def __init__(self, payload: Path):
        self.payload_path = payload
        with open(payload, "rb") as fh:
            fh.seek(CODE_START)
            self.raw_code = fh.read(CODE_SIZE + CODE_GAP_LEN)  # gap included
            fh.seek(DATA_START)
            self.raw_data = fh.read(DATA_RAW_SIZE)             # gap included
            fh.seek(COD_HEADER_OFF)
            self.header = fh.read(44)
        # Logical (runtime) images.
        self.logical_code = (
            self.raw_code[:CODE_GAP_OFF]
            + self.raw_code[CODE_GAP_OFF + CODE_GAP_LEN:CODE_SIZE + CODE_GAP_LEN]
        )
        self.logical_data = (
            self.raw_data[:DATA_GAP_OFF]
            + self.raw_data[DATA_GAP_OFF + DATA_GAP_LEN:]
        )
        assert len(self.logical_code) == CODE_SIZE
        assert len(self.logical_data) == DATA_LOG_SIZE
        self.mh = {n: _u16(self.raw_data, r) for n, r in MINI_HEADER}
        self._parse_classdefs()

    # ---- descriptor ----
    def descriptor(self) -> dict:
        h = self.header
        return {
            "payload_offset": COD_HEADER_OFF,
            "flashId": _u16(h, 0) | (_u16(h, 2) << 16),
            "timeStamp": struct.unpack_from("<I", h, 0x0C)[0],
            "maxTypeListSize": _u16(h, 0x18),
            "data_section": struct.unpack_from("<i", h, 0x1C)[0] & 0xFFFFFFFF,
            "module_info": struct.unpack_from("<i", h, 0x20)[0] & 0xFFFFFFFF,
            "version": _u16(h, 0x24),
            "codeSize": _u16(h, 0x26),
            "dataSize": _u16(h, 0x28),
            "flags": _u16(h, 0x2A),
        }

    # ---- classdefs & routines ----
    def _parse_classdefs(self) -> None:
        d = self.raw_data
        self.num_classdefs = d[5]
        self.classdef_offsets = [
            _u16(d, 52 + i * 2) for i in range(self.num_classdefs)
        ]
        self.classes = []
        for ordinal, off in enumerate(self.classdef_offsets):
            pkg = decode_identifier(d, _u16(d, off + 0))
            cls = decode_identifier(d, _u16(d, off + 2))
            codestart = _u16(d, off + 18)   # logical code offset
            codeend = _u16(d, off + 20)
            attrs = _u16(d, off + 22)
            vrt = _u16(d, off + 24)
            nvrt = _u16(d, off + 26)
            srt = _u16(d, off + 28)
            flds = _u16(d, off + 30)
            methods = []
            for kind, lo, hi in (
                ("virtual", vrt, nvrt),
                ("nonvirtual", nvrt, srt),
                ("static", srt, flds),
            ):
                for k in range((hi - lo) // 2):
                    co = _u16(d, off + lo + k * 2)
                    if co == 0:
                        methods.append(
                            {"kind": kind, "index": k, "code_offset": 0,
                             "name": "<inherited/null>"}
                        )
                        continue
                    methods.append(
                        {"kind": kind, "index": k, "code_offset": co,
                         "name": self._routine_name(co)}
                    )
            self.classes.append({
                "ordinal": ordinal,
                "classdef_data_offset": off,
                "package": pkg,
                "class": cls,
                "fqcn": f"{pkg}.{cls}",
                "codestart": codestart,
                "codeend": codeend,
                "attributes": attrs,
                "methods": methods,
            })

    def _routine_name(self, code_off: int) -> str:
        """Resolve a routine name from its header in the LOGICAL code image.
        A 9-byte header is used when the byte at code_off-5 > 1; else 14-byte.
        The name is a DataBytes (raw-data) identifier offset."""
        c = self.logical_code
        try:
            flag1 = c[code_off - 5] > 1
            name_ds = _u16(c, code_off - 3) if flag1 else _u16(c, code_off - 14)
            return decode_identifier(self.raw_data, name_ds)
        except (IndexError, struct.error):
            return "<unresolved>"

    def find_class(self, name: str):
        for c in self.classes:
            if c["class"] == name or c["fqcn"] == name:
                return c
        return None

    # ---- fixup tables ----
    _FIXUP_NEXT = {
        "routineFixups": "staticRoutineFixups",
        "staticRoutineFixups": "virtualRoutineFixups",
        "virtualRoutineFixups": "classCodeFixups",
    }

    def parse_fixup_table(self, name: str) -> list[dict]:
        """Parse one 4-u16-header member fixup table (aliases/Version6 layout).

        Entry = 2-byte-aligned <classref, name, typeList, advTypeList> u16s,
        then a uvarint extent and ``extent`` bytes of a LE-varint delta chain
        whose running sum gives the LOGICAL code offsets the member is wired
        into (FixupTableEntry.read / _aaBIaV / _aafvV in coddec)."""
        d = self.raw_data
        start = self.mh[name]
        end = self.mh[self._FIXUP_NEXT[name]]
        pos = start
        count = _i16(d, pos)
        pos += 2
        count = abs(count)
        entries = []
        for _ in range(count):
            if pos & 1:
                pos += 1
            cr, nm, tl, atl = (_u16(d, pos + i * 2) for i in range(4))
            pos += 8
            extent, pos = _uvarint(d, pos)
            stop = pos + extent
            cur = 0
            targets = []
            while pos < stop:
                delta, pos = _uvarint(d, pos)
                cur += delta
                targets.append(cur)
            entries.append({
                "table": name,
                "classref_data_offset": cr,
                "member": decode_identifier(d, nm),
                "classref": self._classref_name(cr),
                "typeList": tl,
                "advTypeList": atl,
                "targets": targets,          # logical code offsets
            })
        return entries

    def _classref_name(self, cr_off: int) -> str:
        d = self.raw_data
        s = self.mh["classRefs"]
        e = self.mh["routineFixups"]
        if not (s <= cr_off < e):
            return "<non-classref>"
        try:
            pkg = decode_identifier(d, _u16(d, cr_off + 2))
            cls = decode_identifier(d, _u16(d, cr_off + 4))
            return f"{pkg}.{cls}"
        except (IndexError, struct.error):
            return "<unresolved>"

    def all_fixups(self) -> list[dict]:
        out = []
        for t in ("routineFixups", "staticRoutineFixups", "virtualRoutineFixups"):
            out.extend(self.parse_fixup_table(t))
        return out

    def fixups_targeting(self, code_offset: int) -> list[dict]:
        hits = []
        for e in self.all_fixups():
            if code_offset in e["targets"]:
                hits.append({k: e[k] for k in
                             ("table", "member", "classref", "targets")})
        return hits

    def fixup_target_offsets(self) -> set[int]:
        s: set[int] = set()
        for e in self.all_fixups():
            s.update(e["targets"])
        return s

    def unchanged_code_runs(self, patch_width: int = 4, top: int = 20):
        """Runs of logical code not overwritten by any fixup patch site.

        A fixup patches ``patch_width`` bytes at each target offset (the member
        address operand).  The exact width is loader/opcode dependent; 4 is a
        safe upper bound for a 32-bit operand, so these runs are a LOWER bound
        on what stays byte-identical between the file code and runtime code."""
        sites = sorted(self.fixup_target_offsets())
        runs = []
        prev_end = 0
        for s in sites:
            if s > prev_end:
                runs.append((prev_end, s))          # [start, end)
            prev_end = max(prev_end, s + patch_width)
        if prev_end < CODE_SIZE:
            runs.append((prev_end, CODE_SIZE))
        runs.sort(key=lambda r: r[1] - r[0], reverse=True)
        return [{"start": a, "end": b, "length": b - a} for a, b in runs[:top]]


# --------------------------------------------------------------------------
# Gap characterisation (entropy / zero fraction) -- no external deps.
# --------------------------------------------------------------------------
def _entropy(b: bytes) -> float:
    import math
    from collections import Counter
    n = len(b)
    if n == 0:
        return 0.0
    return -sum((v / n) * math.log2(v / n) for v in Counter(b).values())


def _describe_block(b: bytes) -> dict:
    return {
        "length": len(b),
        "entropy_bits_per_byte": round(_entropy(b), 3),
        "zero_fraction": round(b.count(0) / len(b), 3),
        "ff_fraction": round(b.count(0xFF) / len(b), 3),
        "first16_hex": b[:16].hex(),
        "last16_hex": b[-16:].hex(),
    }


# --------------------------------------------------------------------------
# Subcommands
# --------------------------------------------------------------------------
def cmd_verify(lay: Tls342Layout, args) -> dict:
    code_sha = hashlib.sha256(lay.logical_code).hexdigest()
    data_sha = hashlib.sha256(lay.logical_data).hexdigest()
    desc = lay.descriptor()
    code_gap = lay.raw_code[CODE_GAP_OFF:CODE_GAP_OFF + CODE_GAP_LEN]
    data_gap = lay.raw_data[DATA_GAP_OFF:DATA_GAP_OFF + DATA_GAP_LEN]
    res = {
        "descriptor": desc,
        "descriptor_matches_extraction": (
            desc["codeSize"] == CODE_SIZE and desc["dataSize"] == DATA_RAW_SIZE
        ),
        "logical_code_size": len(lay.logical_code),
        "logical_data_size": len(lay.logical_data),
        "sha256": {
            "logical_code": code_sha,
            "logical_data": data_sha,
            "logical_code_matches_recorded": code_sha == EXPECT_SHA256["code"],
            "logical_data_matches_recorded": data_sha == EXPECT_SHA256["data"],
        },
        "code_gap": {"logical_code_offset": CODE_GAP_OFF,
                     "counted_in_codeSize": False, **_describe_block(code_gap)},
        "data_gap": {"raw_data_offset": DATA_GAP_OFF,
                     "counted_in_dataSize": True, **_describe_block(data_gap)},
    }
    if not args.quiet:
        print(json.dumps(res, indent=2))
    return res


def cmd_classes(lay: Tls342Layout, args) -> list:
    want = set(args.names) if args.names else None
    rows = []
    for c in lay.classes:
        if want and c["class"] not in want and c["fqcn"] not in want:
            continue
        rows.append(c)
    if not args.quiet:
        for c in rows:
            print(f"[{c['ordinal']:2}] {c['fqcn']}  "
                  f"codestart=0x{c['codestart']:04x} codeend=0x{c['codeend']:04x} "
                  f"attrs=0x{c['attributes']:04x}")
            for m in c["methods"]:
                if m["code_offset"]:
                    print(f"     {m['kind']:10} 0x{m['code_offset']:04x}  {m['name']}")
                else:
                    print(f"     {m['kind']:10} ------  {m['name']}")
    return rows


def cmd_fixups(lay: Tls342Layout, args) -> dict:
    off = int(args.code_offset, 0)
    hits = lay.fixups_targeting(off)
    res = {"code_offset": off, "count": len(hits), "fixups": hits}
    if not args.quiet:
        print(json.dumps(res, indent=2))
    return res


def cmd_xlate(lay: Tls342Layout, args) -> dict:
    res: dict = {}
    if args.data_raw is not None:
        r = int(args.data_raw, 0)
        lg = data_raw_to_logical(r)
        res = {"space": "data", "raw": r, "logical": lg,
               "runtime": (data_logical_to_runtime(lg, args.runtime_base)
                           if lg is not None and args.runtime_base else None)}
    elif args.data_logical is not None:
        lg = int(args.data_logical, 0)
        res = {"space": "data", "logical": lg, "raw": data_logical_to_raw(lg),
               "runtime": (data_logical_to_runtime(lg, args.runtime_base)
                           if args.runtime_base else None)}
    elif args.code_raw is not None:
        r = int(args.code_raw, 0)
        res = {"space": "code", "raw": r, "logical": code_raw_to_logical(r)}
    elif args.code_logical is not None:
        lg = int(args.code_logical, 0)
        res = {"space": "code", "logical": lg, "raw": code_logical_to_raw(lg)}
    else:
        print("xlate: give one of --data-raw/--data-logical/--code-raw/--code-logical",
              file=sys.stderr)
        return {}
    if not args.quiet:
        print(json.dumps(res, indent=2))
    return res


def cmd_runs(lay: Tls342Layout, args) -> list:
    runs = lay.unchanged_code_runs(patch_width=args.patch_width, top=args.top)
    if not args.quiet:
        for r in runs:
            print(f"logical code [0x{r['start']:04x}, 0x{r['end']:04x})  "
                  f"len=0x{r['length']:04x} ({r['length']})")
    return runs


def _build_report(lay: Tls342Layout) -> dict:
    code_sha = hashlib.sha256(lay.logical_code).hexdigest()
    data_sha = hashlib.sha256(lay.logical_data).hexdigest()
    key_classes = {}
    for name in TLS_KEY_CLASSES:
        c = lay.find_class(name)
        if c:
            key_classes[name] = {
                "ordinal": c["ordinal"],
                "classdef_data_offset": c["classdef_data_offset"],
                "codestart": c["codestart"],
                "codeend": c["codeend"],
                "methods": [
                    {"kind": m["kind"], "name": m["name"],
                     "code_offset": m["code_offset"]}
                    for m in c["methods"]
                ],
            }
    fixups = lay.all_fixups()
    return {
        "module": "net_rim_crypto-10",
        "os_version": "7.1.0.342",
        "source_payload": str(lay.payload_path),
        "descriptor": lay.descriptor(),
        "geometry": {
            "code_start_payload_off": CODE_START,
            "code_size_logical": CODE_SIZE,
            "code_gap": {"logical_off": CODE_GAP_OFF, "len": CODE_GAP_LEN,
                         "counted_in_codeSize": False},
            "data_start_payload_off": DATA_START,
            "data_size_raw": DATA_RAW_SIZE,
            "data_size_logical": DATA_LOG_SIZE,
            "data_gap": {"raw_off": DATA_GAP_OFF, "len": DATA_GAP_LEN,
                         "counted_in_dataSize": True},
            "marker": {"string": "TLS:->F", "logical_data_off": MARKER_LOG_OFF,
                       "raw_data_off": MARKER_RAW_OFF,
                       "runtime_base_rule": "runtime_base = marker_addr - 0x0d8c"},
        },
        "sha256": {
            "logical_code": code_sha,
            "logical_data": data_sha,
            "matches_recorded": (code_sha == EXPECT_SHA256["code"]
                                 and data_sha == EXPECT_SHA256["data"]),
        },
        "mini_header": {n: lay.mh[n] for n, _ in MINI_HEADER},
        "num_classdefs": lay.num_classdefs,
        "classes": lay.classes,
        "key_classes": key_classes,
        "fixup_tables": {
            "routineFixups": sum(1 for e in fixups if e["table"] == "routineFixups"),
            "staticRoutineFixups": sum(1 for e in fixups if e["table"] == "staticRoutineFixups"),
            "virtualRoutineFixups": sum(1 for e in fixups if e["table"] == "virtualRoutineFixups"),
            "total_target_sites": len(lay.fixup_target_offsets()),
        },
        "longest_unchanged_code_runs_pw4": lay.unchanged_code_runs(4, 15),
    }


def cmd_report(lay: Tls342Layout, args) -> dict:
    rep = _build_report(lay)
    if args.out:
        out = Path(args.out)
        allowed = "/astra_out_js/"
        if allowed not in str(out.resolve()).replace("\\", "/"):
            print(f"refusing to write outside astra_out_js/: {out}", file=sys.stderr)
            sys.exit(2)
        out.write_text(json.dumps(rep, indent=2) + "\n")
        print(f"wrote {out}")
    elif not args.quiet:
        print(json.dumps(rep, indent=2))
    return rep


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--payload", type=Path, default=DEFAULT_PAYLOAD,
                    help="chevka payload (read-only)")
    ap.add_argument("--quiet", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("verify", help="extract, hash and characterise the gaps")

    p = sub.add_parser("classes", help="list classes/methods and code offsets")
    p.add_argument("names", nargs="*", help="limit to these class names")

    p = sub.add_parser("fixups", help="list fixup records targeting a code offset")
    p.add_argument("--code-offset", required=True, help="logical code offset, e.g. 0x836d")

    p = sub.add_parser("xlate", help="translate an offset between spaces")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--data-raw")
    g.add_argument("--data-logical")
    g.add_argument("--code-raw")
    g.add_argument("--code-logical")
    p.add_argument("--runtime-base", type=lambda s: int(s, 0), default=0,
                   help="runtime data base address (=marker_addr-0x0d8c)")

    p = sub.add_parser("runs", help="longest fixup-free (unchanged) code runs")
    p.add_argument("--patch-width", type=int, default=4)
    p.add_argument("--top", type=int, default=20)

    p = sub.add_parser("report", help="emit the full JSON layout report")
    p.add_argument("--out", help="output path (must be under astra_out_js/)")

    args = ap.parse_args(argv)
    lay = Tls342Layout(args.payload)
    return {
        "verify": cmd_verify, "classes": cmd_classes, "fixups": cmd_fixups,
        "xlate": cmd_xlate, "runs": cmd_runs, "report": cmd_report,
    }[args.cmd](lay, args)


if __name__ == "__main__":
    main()
