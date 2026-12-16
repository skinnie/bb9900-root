#!/usr/bin/env python3
"""cod_editor.py: edit a BlackBerry cod sibling file.

Primary capability: append a classref entry to the data-section's classref
table, fixing up the data-section mini-header offsets of every subsection that
sits AFTER the classref table, plus the file header's dataSize.

Format (RIM .cod sib, Codfile v>=76), derived from coddec sources:

  File header (44 bytes, little-endian):
    0x00  int   flashId        (-16162 = 0xFFFFC0DE)
    0x04  int   section_number (0)
    0x08  int   vtable_pointer (0)
    0x0C  int   timeStamp
    0x10  int   userVersion
    0x14  int   fieldref_pointer (0)
    0x18  u16   maxTypeListSize
    0x1A  u16   reserved (-1)
    0x1C  int   data_section (-1)
    0x20  int   module_info (-1)
    0x24  u16   version
    0x26  u16   codeSize     <-- unsigned 16 bit
    0x28  u16   dataSize     <-- unsigned 16 bit (this is bumped by +8)
    0x2A  u16   flags
    0x2C  code section (codeSize bytes)
    code+0x2C  data section (dataSize bytes)
    after data: optional sig blocks (not touched here)

  Data-section mini header (starts at file offset 0x2C + codeSize):
    +0..+9    10 bytes (skipped by coddec)
    +10 u16   initializedStaticData offset
    +12 u16   strings_l
    +14 u16   typeLists
    +16 u16   interfaceRefs
    +18 u16   classRefs            <-- our target table start
    +20 u16   routineFixups        <-- end of classRefs
    +22 u16   staticRoutineFixups
    +24 u16   virtualRoutineFixups
    +26 u16   classCodeFixups
    +28 u16   classDataFixups / skipped if aliasesFlag
    +30 u16   fieldsFixups
    +32 u16   localFieldsFixups
    +34 u16   staticFieldsFixups
    +36 u16   moduleCodeFixups OR nativeRoutines
    +38 u16   staticSize (NOT a data-section offset; do NOT bump)
    +40..     entry points, etc.

  classref entry (8 bytes):
    u16 moduleOrdinal   (for ModId=0x0001 pass 0x0001 — "own module")
    u16 pkgNameOffset   (data-section offset of the package Identifier)
    u16 clsNameOffset   (data-section offset of the class Identifier)
    u8  always 0
    u8  classDef ordinal (0 for foreign)

NOTE: the "PkgId/ClsId" terminology from caller is the same as the 16-bit
value stored here; coddec reads it as `readUnsignedShort()` and looks it up
in the DataBytes identifier table.  So 0x13b5 / 0x201f get written as LE.

Insertion point is the end of the classref table (= old routineFixups
offset).  All subsection offsets at indices >= classRefs stay put EXCEPT
classRefs itself; routineFixups onward each get +8.

The number of classref entries is derived by coddec as
(routineFixups.offset - classRefs.offset) / 8, so after we shift
routineFixups by +8 the count increments to 137 with no explicit counter to
bump.
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path


# Offsets inside the data-section mini-header, in order.  Each is a u16
# data-section-relative offset.  Flag indicates whether the entry sits in
# the file (True) or is read conditionally; we treat all of them as present
# for the sibling layout we deal with (Version>=76, aliasesFlag either).
_MINI_HEADER_U16_FIELDS = [
    ("initStaticData",       10),
    ("strings_l",            12),
    ("typeLists",            14),
    ("interfaceRefs",        16),
    ("classRefs",            18),
    ("routineFixups",        20),
    ("staticRoutineFixups",  22),
    ("virtualRoutineFixups", 24),
    ("classCodeFixups",      26),
    ("classDataFixups",      28),   # or "reserved" if aliases flag
    ("fieldsFixups",         30),
    ("localFieldsFixups",    32),
    ("staticFieldsFixups",   34),
    ("moduleOrNative",       36),
    # staticSize at +38 is NOT an offset.
]

# File header fields that matter.
FH_FLASH_ID   = 0x00
FH_VERSION    = 0x24
FH_CODE_SIZE  = 0x26
FH_DATA_SIZE  = 0x28
HEADER_LEN    = 0x2C


class CodFile:
    def __init__(self, raw: bytes):
        self.raw = bytearray(raw)
        self._parse_header()
        self._parse_mini_header()

    def _parse_header(self) -> None:
        flash = struct.unpack_from("<i", self.raw, FH_FLASH_ID)[0]
        if flash != -16162:
            raise ValueError(f"bad flashId {flash:#x}")
        self.version   = struct.unpack_from("<H", self.raw, FH_VERSION)[0]
        self.code_size = struct.unpack_from("<H", self.raw, FH_CODE_SIZE)[0]
        self.data_size = struct.unpack_from("<H", self.raw, FH_DATA_SIZE)[0]
        self.data_off  = HEADER_LEN + self.code_size

    def _parse_mini_header(self) -> None:
        self.mh: dict[str, int] = {}
        for name, rel in _MINI_HEADER_U16_FIELDS:
            self.mh[name] = struct.unpack_from(
                "<H", self.raw, self.data_off + rel
            )[0]

    # ----- classref inspection ---------------------------------------
    def classref_bounds(self) -> tuple[int, int, int]:
        """Return (data-section start, data-section end, count)."""
        s = self.mh["classRefs"]
        e = self.mh["routineFixups"]
        return s, e, (e - s) // 8

    def classref_entry(self, ord_: int) -> tuple[int, int, int, int, int]:
        s = self.mh["classRefs"]
        o = self.data_off + s + ord_ * 8
        mod = struct.unpack_from("<H", self.raw, o)[0]
        pkg = struct.unpack_from("<H", self.raw, o + 2)[0]
        cls = struct.unpack_from("<H", self.raw, o + 4)[0]
        zero = self.raw[o + 6]
        cdef = self.raw[o + 7]
        return mod, pkg, cls, zero, cdef

    # ----- mutations -------------------------------------------------
    def append_classref(self, mod: int, pkg: int, cls: int,
                        classdef_ord: int = 0) -> int:
        """Insert a classref at the END of the table.

        Returns the slot index (0-based) of the new entry.
        """
        s, e, count = self.classref_bounds()
        insert_data = e                   # data-section offset of insertion
        insert_file = self.data_off + e   # file offset

        entry = struct.pack("<HHHBB", mod & 0xFFFF, pkg & 0xFFFF,
                            cls & 0xFFFF, 0, classdef_ord & 0xFF)
        assert len(entry) == 8

        # Patch mini-header offsets: every u16 field with value >= insert_data
        # needs to move by +8.  classRefs itself has value == s < insert_data,
        # so stays.  routineFixups has value == insert_data, so bumps.
        for name, rel in _MINI_HEADER_U16_FIELDS:
            pos = self.data_off + rel
            v = struct.unpack_from("<H", self.raw, pos)[0]
            if v >= insert_data:
                struct.pack_into("<H", self.raw, pos, (v + 8) & 0xFFFF)

        # Patch file header dataSize.
        new_data_size = self.data_size + 8
        if new_data_size > 0xFFFF:
            raise ValueError("new dataSize overflows u16 field")
        struct.pack_into("<H", self.raw, FH_DATA_SIZE, new_data_size)

        # Splice the entry into the byte stream.
        self.raw = self.raw[:insert_file] + entry + self.raw[insert_file:]

        # Refresh cached values.
        self._parse_header()
        self._parse_mini_header()
        return count  # old count == new slot index (0-based)

    def append_identifier_from_refs(self, encoded: bytes,
                                     refs_path: "str | Path") -> int:
        """Append encoded identifier bytes (plus 0x00 terminator, padded to 2)
        to the end of DataBytes, using an instrumented-coddec REF_DUMP file as
        the ground-truth list of u16 positions to bump.

        refs_path points to a file whose lines look like:
          REF_DUMP: file=0x<hex> kind=<kind> val=0x<hex> origin=<...>

        For each such line whose val >= insert_data and val != 0xFFFF, we
        bump the u16 at `file` by +N.  Mini-header offsets at data_off+10..+36
        are bumped by name (not in REF_DUMP).  Verified on net_rim_crypto-10
        2026-12-11: grown sib parses cleanly through instrumented coddec.

        Build the refs file against the UNMODIFIED stock sib with the
        instrumented coddec at
        `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/gmaps-bb/tools/coddec`.
        """
        import re
        if not encoded or encoded[-1] == 0:
            raise ValueError("encoded must be non-empty and not NUL-terminated")
        payload = bytes(encoded) + b"\x00"
        if len(payload) & 1:
            payload += b"\x00"
        n = len(payload)
        insert_data = self.mh["initStaticData"]
        insert_file = self.data_off + insert_data

        pat = re.compile(r"file=0x([0-9a-fA-F]+) kind=\S+ val=0x([0-9a-fA-F]+)")
        refs: list[tuple[int, int]] = []
        for line in Path(refs_path).read_text().splitlines():
            m = pat.search(line)
            if m:
                refs.append((int(m.group(1), 16), int(m.group(2), 16)))

        # Mini-header +10..+36 u16s — bump by name (REF_DUMP omits these).
        for _name, rel in _MINI_HEADER_U16_FIELDS:
            pos = self.data_off + rel
            v = struct.unpack_from("<H", self.raw, pos)[0]
            if v != 0xFFFF and v >= insert_data:
                struct.pack_into("<H", self.raw, pos, (v + n) & 0xFFFF)

        # Every REF_DUMP position whose val lives in post-DataBytes.
        for fp, val in refs:
            if val == 0xFFFF or val < insert_data:
                continue
            cur = struct.unpack_from("<H", self.raw, fp)[0]
            if cur != val:
                # The refs file is stale or the file was pre-modified; skip
                # silently — REF_DUMP captured a snapshot of stock, so file
                # should still match until we splice.
                continue
            struct.pack_into("<H", self.raw, fp, (val + n) & 0xFFFF)

        # File-header dataSize.
        new_data_size = self.data_size + n
        if new_data_size > 0xFFFF:
            raise ValueError(f"dataSize overflow: {new_data_size}")
        struct.pack_into("<H", self.raw, FH_DATA_SIZE, new_data_size)

        # Splice.
        self.raw = self.raw[:insert_file] + payload + self.raw[insert_file:]
        self._parse_header()
        self._parse_mini_header()
        return insert_data

    def append_identifier(self, encoded: bytes) -> int:
        """Append encoded identifier bytes (plus 0x00 terminator) to the end
        of DataBytes section.  Returns the data-section offset of the new
        identifier's first byte (suitable as a classref pkg/cls value).

        End-of-DataBytes = mh['initStaticData'] (first field after DataBytes).
        Every u16 offset in the post-DataBytes region that stores a
        data-section offset >= insert_data must shift by +N.  See the
        databytes_grow_spec.md for the full enumeration.  Covered here (for
        aliasesFlag=true, Version>=76):
          - 14 mini-header u16s                    (A)
          - numClassDefs classdef-entry offsets    (B)
          - 4-u16 headers <cr,nm,tl,atl>: routineFixups, staticRoutineFixups,
            virtualRoutineFixups, fieldsFixups, staticFieldsFixups  (C/D/E/H/J)
            Bump cr/tl/atl iff >= insert_data; nm is a DataBytes offset, stays.
          - 1-u16 headers <cr>: classCodeFixups  (F)
          - file-header dataSize
        Tables that do NOT need entry-level bumps in aliases mode:
          - classDataFixups (empty), localFieldsFixups (MemberRefLocal is u8+u8
            = pure ordinals), moduleCodeFixups (u8 + varint = no offsets),
            interfaceMethodRefs (empty), typeLists (classref ordinals, not
            offsets), initStaticData (DataBytes-internal offsets only).
        """
        if not encoded or encoded[-1] == 0:
            raise ValueError("encoded must be non-empty and not NUL-terminated")
        payload = bytes(encoded) + b"\x00"
        if len(payload) & 1:
            payload += b"\x00"
        n = len(payload)

        insert_data = self.mh["initStaticData"]  # end of DataBytes
        insert_file = self.data_off + insert_data

        def _bump(pos: int) -> None:
            """Bump a u16 at file position `pos` by +n if the value is a
            real data-section offset.  0xffff is the TypeLists.Something
            sentinel and must stay put; 0 is nullTypeList (<insert_data so
            the >= check already skips it)."""
            v = struct.unpack_from("<H", self.raw, pos)[0]
            if v == 0xFFFF:
                return
            if v >= insert_data:
                struct.pack_into("<H", self.raw, pos, (v + n) & 0xFFFF)

        # A: mini-header offsets
        for name, rel in _MINI_HEADER_U16_FIELDS:
            pos = self.data_off + rel
            v = struct.unpack_from("<H", self.raw, pos)[0]
            if v >= insert_data:
                struct.pack_into("<H", self.raw, pos, (v + n) & 0xFFFF)

        # Collector for B'''.
        _all_routine_code_offsets: list[int] = []

        # B: classdef u16 entries at +52
        num_cdef = self.raw[self.data_off + 5]
        cdef_entry_ds: list[int] = []
        for i in range(num_cdef):
            pos = self.data_off + 52 + i * 2
            v = struct.unpack_from("<H", self.raw, pos)[0]
            cdef_entry_ds.append(v)  # pre-bump data-section offset
            if v >= insert_data:
                struct.pack_into("<H", self.raw, pos, (v + n) & 0xFFFF)

        # B': per-ClassDefLocal body walk.  Each ClassDef is 40 bytes of
        # header + routine/field/interface blobs.  Within the 40-byte header
        # bytes +24..+39 hold eight CLASS-DEF-RELATIVE u16 offsets:
        #   +24 virtualRoutines  +26 nonVirtualRoutines  +28 staticRoutines
        #   +30 fieldsDefinitions  +32 staticFieldsDefinitions
        #   +34 interfaces  +36 fieldDefAttrs  +38 staticFieldDefAttrs
        # (relative — stay put when we grow DataBytes.)
        #
        # Non-static FieldDefLocal: 4 bytes = u16 nameIdent (DataBytes-internal,
        # don't bump) + u16 typeList (data-section-relative, BUMP if >= insert).
        # Static FieldDefLocal: 6 bytes = above + u16 address (NOT an offset,
        # don't bump).
        for cd_ds in cdef_entry_ds:
            cd_file = self.data_off + cd_ds
            fields_rel = struct.unpack_from("<H", self.raw, cd_file + 30)[0]
            sfields_rel = struct.unpack_from("<H", self.raw, cd_file + 32)[0]
            ifaces_rel = struct.unpack_from("<H", self.raw, cd_file + 34)[0]
            # Non-static field defs (4 B each)
            for fpos in range(cd_file + fields_rel, cd_file + sfields_rel, 4):
                _bump(fpos + 2)
            # Static field defs (6 B each)
            for fpos in range(cd_file + sfields_rel, cd_file + ifaces_rel, 6):
                _bump(fpos + 2)

            # Routine code offsets collected per ClassDef; sequential pass below.
            vrt_rel = struct.unpack_from("<H", self.raw, cd_file + 24)[0]
            nvrt_rel = struct.unpack_from("<H", self.raw, cd_file + 26)[0]
            srt_rel = struct.unpack_from("<H", self.raw, cd_file + 28)[0]
            flds_rel = struct.unpack_from("<H", self.raw, cd_file + 30)[0]
            routine_table_bounds = [
                (cd_file + vrt_rel,  cd_file + nvrt_rel),
                (cd_file + nvrt_rel, cd_file + srt_rel),
                (cd_file + srt_rel,  cd_file + flds_rel),
            ]
            for tstart, tend in routine_table_bounds:
                for rpos in range(tstart, tend, 2):
                    code_offset = struct.unpack_from("<H", self.raw, rpos)[0]
                    if code_offset == 0:
                        continue
                    _all_routine_code_offsets.append(code_offset)

        # B'': InterfaceMethodRefs sit between mh['interfaceRefs'] and
        # mh['classRefs'].  Entry is 8 B: u8+u8 classDefRef ordinals,
        # u16 name (DataBytes ident, no bump), u16 protoTypeList (BUMP),
        # u16 typeList (BUMP).
        imr_start = self.data_off + self.mh["interfaceRefs"]
        imr_end = self.data_off + self.mh["classRefs"]
        for epos in range(imr_start, imr_end, 8):
            _bump(epos + 4)
            _bump(epos + 6)

        # B''': Sequential walk of routines in code section.  Each routine
        # occupies:
        #   stackmaps (prev_end ... hdr_start)  — 4 B each, +2 is typeList u16
        #   header (hdr_start ... code_offset)  — 9 B flag1=true, 14 B flag1=false
        #                                          typeList/protoTypeList u16s inside
        #   bytecode (code_offset ... + l1)
        #   exception handlers if attributes & 0x40:
        #     2 B first-start u16 + N * (6 B body + 2 B next-start u16) terminator
        # flag1 = byte at code_offset - 5 is > 1 (per RoutineLocal.read:62)
        # Our codfile version is >=78 so no post-bytecode verifySlack(2).
        _all_routine_code_offsets.sort()
        prev_end = 0
        for code_offset in _all_routine_code_offsets:
            code_file = HEADER_LEN + code_offset
            flag1 = self.raw[code_file - 5] > 1
            hdr_size = 9 if flag1 else 14
            hdr = code_file - hdr_size

            # Walk stackmaps [prev_end_file, hdr) – 4 B each, bump u16 at +2.
            sm_start_file = HEADER_LEN + prev_end
            for epos in range(sm_start_file, hdr, 4):
                _bump(epos + 2)

            # Header typeList + protoTypeList.
            if flag1:
                tl_positions = (hdr + 0, hdr + 2)
                bc_len = self.raw[hdr + 4] - 2  # byte - 2
                attrs = self.raw[hdr + 5]        # u8
            else:
                tl_positions = (hdr + 2, hdr + 4)
                bc_len = struct.unpack_from("<H", self.raw, hdr + 6)[0]
                attrs = struct.unpack_from("<H", self.raw, hdr + 8)[0]
            for tl_pos in tl_positions:
                _bump(tl_pos)

            # Compute post-bytecode position (bytecode end in code-offset space).
            post_bc = code_offset + bc_len
            if attrs & 0x40:
                # Walk exception handlers in-situ to find the terminator.
                pos = HEADER_LEN + post_bc
                while True:
                    k2 = struct.unpack_from("<H", self.raw, pos)[0]
                    pos += 2
                    if k2 == 0xFFFF:
                        break
                    pos += 6  # ExceptionHandler body skip
                post_bc = pos - HEADER_LEN
            prev_end = post_bc

        # C/D/E/H/J: walk each 4-u16-header fixup table and bump cr/tl/atl.
        # Mini-header start/end offsets have been bumped already -- but the
        # TABLE BODIES still live at pre-splice file positions (splice not
        # done yet).  Use the ORIGINAL mini-header values for walking.
        orig_mh = dict(self.mh)
        for name, rel in _MINI_HEADER_U16_FIELDS:
            pos = self.data_off + rel
            v = struct.unpack_from("<H", self.raw, pos)[0]
            if v >= insert_data:
                orig_mh[name] = v - n
            else:
                orig_mh[name] = v

        # Table boundaries (aliases-mode layout).  In aliases mode the +28
        # mini-header slot ("classDataFixups") stores an unrelated value
        # (exportStrings aliasing), so classCodeFixups directly abuts
        # fieldsFixups.
        _NEXT = {
            "routineFixups":       "staticRoutineFixups",
            "staticRoutineFixups": "virtualRoutineFixups",
            "virtualRoutineFixups":"classCodeFixups",
            "classCodeFixups":     "fieldsFixups",
            "fieldsFixups":        "localFieldsFixups",
            "staticFieldsFixups":  "moduleOrNative",
        }
        # AdvancedMemberRef (4-u16 header): only the routine-fixup trio uses
        # it (mebbeIsRoutineFixups=true at coddec DataSection:323-330).
        FOUR_U16_TABLES = [
            "routineFixups", "staticRoutineFixups", "virtualRoutineFixups",
        ]
        # MemberRef (3-u16 header): fields/staticFields use mebbeIsRoutineFixups
        # =false at coddec DataSection:337-340, so no advancedTypeList.
        THREE_U16_TABLES = ["fieldsFixups", "staticFieldsFixups"]
        # MemberRefLocal via _aaV(2-arg): just u16 cr + varint deltas.
        ONE_U16_TABLES = ["classCodeFixups"]

        for tbl in FOUR_U16_TABLES:
            self._bump_fixup_table_nu16(
                orig_mh[tbl], orig_mh[_NEXT[tbl]], insert_data, n,
                header_u16s=4, bump_mask=(True, False, True, True),
            )
        for tbl in THREE_U16_TABLES:
            self._bump_fixup_table_nu16(
                orig_mh[tbl], orig_mh[_NEXT[tbl]], insert_data, n,
                header_u16s=3, bump_mask=(True, False, True),
            )
        for tbl in ONE_U16_TABLES:
            self._bump_fixup_table_nu16(
                orig_mh[tbl], orig_mh[_NEXT[tbl]], insert_data, n,
                header_u16s=1, bump_mask=(True,),
            )

        # Update file-header dataSize.
        new_data_size = self.data_size + n
        if new_data_size > 0xFFFF:
            raise ValueError(f"dataSize overflow: {new_data_size}")
        struct.pack_into("<H", self.raw, FH_DATA_SIZE, new_data_size)

        # Splice.
        self.raw = self.raw[:insert_file] + payload + self.raw[insert_file:]
        self._parse_header()
        self._parse_mini_header()
        return insert_data

    def _bump_fixup_table_nu16(self, start_ds: int, end_ds: int,
                               insert_data: int, n: int,
                               header_u16s: int,
                               bump_mask: tuple) -> None:
        """Walk a fixup table in-place and conditionally bump the per-entry
        u16 header fields.  Format:
          <count> then abs(count) entries, each 2-byte aligned,
          with `header_u16s` u16s (optionally bumped per `bump_mask`)
          + uvarint extent + extent bytes of varint-delta payload.
        4-u16 and 3-u16 tables use `<i16 signed count>`, 1-u16 uses
        `<u16 unsigned count>`.  abs() handles both.
        """
        if end_ds <= start_ds:
            return
        assert len(bump_mask) == header_u16s
        pos = self.data_off + start_ds
        count_s = struct.unpack_from("<h", self.raw, pos)[0]
        pos += 2
        count = abs(count_s)
        for _ in range(count):
            while pos & 1:
                pos += 1
            for i, bump in enumerate(bump_mask):
                fpos = pos + i * 2
                if bump:
                    v = struct.unpack_from("<H", self.raw, fpos)[0]
                    if v != 0xFFFF and v >= insert_data:
                        struct.pack_into("<H", self.raw, fpos,
                                         (v + n) & 0xFFFF)
            pos += header_u16s * 2
            extent, pos = _read_uvarint(bytes(self.raw), pos)
            pos += extent

    def save(self, path: Path) -> None:
        path.write_bytes(bytes(self.raw))


def _dump(cod: CodFile) -> None:
    s, e, n = cod.classref_bounds()
    print(f"data section: file offset 0x{cod.data_off:x}, size {cod.data_size}")
    print(f"classref table: data=0x{s:04x}..0x{e:04x}  file=0x{cod.data_off+s:x}..0x{cod.data_off+e:x}  count={n}")
    print("mini header:")
    for name, rel in _MINI_HEADER_U16_FIELDS:
        print(f"  +{rel:2d}  {name:22s} 0x{cod.mh[name]:04x}")


def _read_uvarint(buf: bytes, pos: int) -> tuple[int, int]:
    """readUnsignedShort1: LE 7-bit continuation varint, max 2 real bytes used."""
    i = 0
    j = 0
    while True:
        k = buf[pos]
        pos += 1
        i = ((k & 0x7f) << j) + i
        j += 7
        if (k & 0x80) == 0:
            break
    return i & 0xffff, pos


def _write_mb_varint(i: int) -> bytes:
    """writeMultibyteShort LE path: emit 1-3 continuation bytes."""
    i &= 0xffff
    out = bytearray()
    while (i & 0xffffff80) != 0:
        out.append((i & 0x7f) | 0x80)
        i >>= 7
    out.append(i & 0x7f)
    return bytes(out)


def _decode_deltas(buf: bytes, pos: int, extent: int) -> tuple[list[int], int]:
    """Decode a run of `extent` bytes of LE-varint delta-chain offsets."""
    end = pos + extent
    cur = 0
    offs: list[int] = []
    while pos < end:
        d, pos = _read_uvarint(buf, pos)
        cur += d
        offs.append(cur)
    if pos != end:
        raise ValueError(f"delta chain over-read by {pos - end}")
    return offs, pos


def _encode_deltas(offsets: list[int]) -> tuple[bytes, int]:
    """Encode a delta-chain. Returns (payload_bytes, extent).

    extent is len(payload_bytes).  No padding added here - caller aligns."""
    out = bytearray()
    prev = 0
    for v in offsets:
        if v < prev:
            raise ValueError(f"deltas must be non-decreasing: {prev:#x} -> {v:#x}")
        out.extend(_write_mb_varint(v - prev))
        prev = v
    return bytes(out), len(out)


class RoutineFixupEntry:
    __slots__ = ("cr_ofs", "nm_ofs", "tl_ofs", "atl_ofs", "offsets")

    def __init__(self, cr_ofs: int, nm_ofs: int, tl_ofs: int, atl_ofs: int,
                 offsets: list[int]):
        self.cr_ofs = cr_ofs
        self.nm_ofs = nm_ofs
        self.tl_ofs = tl_ofs
        self.atl_ofs = atl_ofs
        self.offsets = offsets

    def header_bytes(self) -> bytes:
        return struct.pack("<HHHH", self.cr_ofs, self.nm_ofs,
                           self.tl_ofs, self.atl_ofs)


class ClassCodeFixupEntry:
    __slots__ = ("cr_ofs", "offsets")

    def __init__(self, cr_ofs: int, offsets: list[int]):
        self.cr_ofs = cr_ofs
        self.offsets = offsets


def _parse_routine_fixups(cod: "CodFile") -> tuple[int, list["RoutineFixupEntry"]]:
    """Parse aliased-mode routineFixups. Returns (count_sign_was_positive, entries)."""
    raw = bytes(cod.raw)
    rf_file = cod.data_off + cod.mh["routineFixups"]
    rf_end = cod.data_off + cod.mh["staticRoutineFixups"]
    count_signed = struct.unpack_from("<h", raw, rf_file)[0]
    positive = count_signed >= 0
    count = abs(count_signed)
    pos = rf_file + 2
    entries: list[RoutineFixupEntry] = []
    for _ in range(count):
        # entry align=2 within table
        while pos & 1:
            pos += 1
        cr, nm, tl, atl = struct.unpack_from("<HHHH", raw, pos)
        pos += 8
        extent, pos = _read_uvarint(raw, pos)
        offs, pos = _decode_deltas(raw, pos, extent)
        entries.append(RoutineFixupEntry(cr, nm, tl, atl, offs))
    # Position should be <= rf_end; any trailing slack belongs to next table.
    if pos > rf_end:
        raise ValueError(f"routineFixups over-read: pos 0x{pos:x} > end 0x{rf_end:x}")
    return (positive, entries)


def _parse_class_code_fixups(cod: "CodFile") -> list["ClassCodeFixupEntry"]:
    raw = bytes(cod.raw)
    ccf_file = cod.data_off + cod.mh["classCodeFixups"]
    ccf_end = cod.data_off + cod.mh["fieldsFixups"]
    count = struct.unpack_from("<H", raw, ccf_file)[0]
    pos = ccf_file + 2
    entries: list[ClassCodeFixupEntry] = []
    for _ in range(count):
        while pos & 1:
            pos += 1
        cr = struct.unpack_from("<H", raw, pos)[0]
        pos += 2
        extent, pos = _read_uvarint(raw, pos)
        offs, pos = _decode_deltas(raw, pos, extent)
        entries.append(ClassCodeFixupEntry(cr, offs))
    if pos > ccf_end:
        raise ValueError(f"classCodeFixups over-read: pos 0x{pos:x} > end 0x{ccf_end:x}")
    return entries


def _serialize_routine_fixups(entries: list[RoutineFixupEntry],
                              positive: bool) -> bytes:
    """Serialize into aliased-mode form. Pads each entry to 2-byte alignment."""
    out = bytearray()
    n = len(entries)
    stored = n if positive else -n
    out.extend(struct.pack("<h", stored))
    for e in entries:
        if len(out) & 1:
            out.append(0)
        out.extend(e.header_bytes())
        payload, extent = _encode_deltas(e.offsets)
        out.extend(_write_mb_varint(extent))
        out.extend(payload)
    # The NEXT table (staticRoutineFixups) is 2-aligned; its verifySlack(2)
    # consumes at most 1 pad byte.  We emit that pad byte here if needed so
    # downstream offsets only shift by our net insertion count.
    if len(out) & 1:
        out.append(0)
    return bytes(out)


def _serialize_class_code_fixups(entries: list[ClassCodeFixupEntry]) -> bytes:
    """Serialize classCodeFixups table (u16 unsigned count + entries)."""
    out = bytearray()
    out.extend(struct.pack("<H", len(entries)))
    for e in entries:
        if len(out) & 1:
            out.append(0)
        out.extend(struct.pack("<H", e.cr_ofs))
        payload, extent = _encode_deltas(e.offsets)
        out.extend(_write_mb_varint(extent))
        out.extend(payload)
    if len(out) & 1:
        out.append(0)
    return bytes(out)


def _replace_table(cod: "CodFile", start_field: str, end_field: str,
                   new_bytes: bytes) -> None:
    """Splice new_bytes to replace the table from start_field to end_field.

    Shifts all mini-header offsets whose value >= end_field's value by delta.
    Shifts the file dataSize by delta.
    """
    old_start_ds = cod.mh[start_field]
    old_end_ds = cod.mh[end_field]
    old_len = old_end_ds - old_start_ds
    new_len = len(new_bytes)
    delta = new_len - old_len

    file_start = cod.data_off + old_start_ds
    file_end = cod.data_off + old_end_ds

    cod.raw = cod.raw[:file_start] + bytearray(new_bytes) + cod.raw[file_end:]

    # Shift mini-header offsets.  Anything whose value is strictly greater
    # than old_start_ds AND >= old_end_ds moves by `delta`.  Simpler rule:
    # fields whose value >= old_end_ds shift (classRefs, routineFixups, ...).
    for name, rel in _MINI_HEADER_U16_FIELDS:
        pos = cod.data_off + rel
        v = struct.unpack_from("<H", cod.raw, pos)[0]
        if v >= old_end_ds:
            new_v = (v + delta) & 0xffff
            struct.pack_into("<H", cod.raw, pos, new_v)

    # Update file-header dataSize.
    new_ds = cod.data_size + delta
    if new_ds > 0xFFFF or new_ds < 0:
        raise ValueError(f"dataSize overflow after splice: {new_ds}")
    struct.pack_into("<H", cod.raw, FH_DATA_SIZE, new_ds)

    cod._parse_header()
    cod._parse_mini_header()


def _code_write(cod: "CodFile", code_offset: int, data: bytes) -> None:
    """Overwrite `data` bytes into the code section at code_offset."""
    file_off = HEADER_LEN + code_offset
    if code_offset + len(data) > cod.code_size:
        raise ValueError("code write overflows code section")
    for i, b in enumerate(data):
        cod.raw[file_off + i] = b


def _find_ccf_entry(entries: list[ClassCodeFixupEntry], cr_ofs: int) -> int:
    for i, e in enumerate(entries):
        if e.cr_ofs == cr_ofs:
            return i
    return -1


def redirect_call_site(cod: "CodFile",
                       from_cr: int, to_cr: int,
                       code_offset: int,
                       from_mbr_ord: int, to_mbr_ord: int,
                       to_mbr_hdr: tuple[int, int, int, int] | None = None) -> None:
    """Move a single memberref+classref fixup pair from (from_mbr_ord,from_cr)
    to (to_mbr_ord,to_cr).

    code_offset is the routineFixups fixup offset (invokespecial_lib's operand
    slot).  The companion classref fixup for the preceding new_lib sits at
    code_offset - 4.

    If to_mbr_ord == len(entries), a new routineFixups entry is appended,
    cloning the from entry's nm/tl/atl unless to_mbr_hdr overrides them.

    If no classCodeFixups entry exists for to_cr, one is created.
    """
    rf_pos, rf_entries = _parse_routine_fixups(cod)

    # routineFixups: remove code_offset from from_mbr_ord entry.
    fe = rf_entries[from_mbr_ord]
    if code_offset not in fe.offsets:
        raise ValueError(f"routineFixups[{from_mbr_ord}] does not list "
                         f"code offset 0x{code_offset:x}")
    fe.offsets.remove(code_offset)

    # routineFixups: ensure to_mbr_ord entry exists and has code_offset.
    if to_mbr_ord == len(rf_entries):
        if to_mbr_hdr is None:
            # Clone from entry's nm/tl/atl; override cr.
            to_mbr_hdr = (to_cr, fe.nm_ofs, fe.tl_ofs, fe.atl_ofs)
        else:
            to_mbr_hdr = (to_cr, to_mbr_hdr[1], to_mbr_hdr[2], to_mbr_hdr[3])
        new_entry = RoutineFixupEntry(to_mbr_hdr[0], to_mbr_hdr[1],
                                      to_mbr_hdr[2], to_mbr_hdr[3],
                                      [code_offset])
        rf_entries.append(new_entry)
    elif to_mbr_ord < len(rf_entries):
        te = rf_entries[to_mbr_ord]
        if te.cr_ofs != to_cr:
            raise ValueError(f"routineFixups[{to_mbr_ord}] has cr 0x{te.cr_ofs:x} "
                             f"!= expected 0x{to_cr:x}")
        if code_offset in te.offsets:
            raise ValueError("code offset already present in dest entry")
        te.offsets.append(code_offset)
        te.offsets.sort()
    else:
        raise ValueError(f"to_mbr_ord {to_mbr_ord} too large; "
                         f"only {len(rf_entries)} entries")

    # classCodeFixups: move code_offset - 4 from entry(cr=from_cr) to
    # entry(cr=to_cr), creating the dest entry if needed.
    ccf_entries = _parse_class_code_fixups(cod)
    ccf_code_offset = code_offset - 4
    src_idx = _find_ccf_entry(ccf_entries, from_cr)
    if src_idx < 0:
        raise ValueError(f"classCodeFixups has no entry with cr=0x{from_cr:x}")
    se = ccf_entries[src_idx]
    if ccf_code_offset not in se.offsets:
        raise ValueError(f"classCodeFixups[{src_idx}] cr=0x{from_cr:x} "
                         f"does not list 0x{ccf_code_offset:x}")
    se.offsets.remove(ccf_code_offset)

    dst_idx = _find_ccf_entry(ccf_entries, to_cr)
    if dst_idx < 0:
        ccf_entries.append(ClassCodeFixupEntry(to_cr, [ccf_code_offset]))
    else:
        de = ccf_entries[dst_idx]
        if ccf_code_offset in de.offsets:
            raise ValueError("ccf code offset already in dest entry")
        de.offsets.append(ccf_code_offset)
        de.offsets.sort()

    # Serialize both tables and splice.
    # We must splice routineFixups FIRST (because the ccf offsets are
    # read-again after; but since we parsed ccf into Python lists, the
    # order doesn't affect correctness.  Splice in file-offset order.
    # routineFixups sits BEFORE classCodeFixups, so splice it first.
    new_rf = _serialize_routine_fixups(rf_entries, rf_pos)
    _replace_table(cod, "routineFixups", "staticRoutineFixups", new_rf)

    new_ccf = _serialize_class_code_fixups(ccf_entries)
    _replace_table(cod, "classCodeFixups", "fieldsFixups", new_ccf)


def remove_fixup_offset_rf(cod: "CodFile", mbr_ord: int, code_offset: int) -> None:
    pos, entries = _parse_routine_fixups(cod)
    e = entries[mbr_ord]
    if code_offset not in e.offsets:
        raise ValueError(f"routineFixups[{mbr_ord}] does not list "
                         f"0x{code_offset:x}")
    e.offsets.remove(code_offset)
    new_rf = _serialize_routine_fixups(entries, pos)
    _replace_table(cod, "routineFixups", "staticRoutineFixups", new_rf)


def remove_fixup_offset_ccf(cod: "CodFile", cr_ofs: int, code_offset: int) -> None:
    entries = _parse_class_code_fixups(cod)
    idx = _find_ccf_entry(entries, cr_ofs)
    if idx < 0:
        raise ValueError(f"classCodeFixups has no entry cr=0x{cr_ofs:x}")
    e = entries[idx]
    if code_offset not in e.offsets:
        raise ValueError(f"classCodeFixups[{idx}] cr=0x{cr_ofs:x} does not "
                         f"list 0x{code_offset:x}")
    e.offsets.remove(code_offset)
    new_ccf = _serialize_class_code_fixups(entries)
    _replace_table(cod, "classCodeFixups", "fieldsFixups", new_ccf)


def _dump_class_code_fixups(cod: "CodFile") -> None:
    entries = _parse_class_code_fixups(cod)
    ccf_file = cod.data_off + cod.mh["classCodeFixups"]
    ccf_end = cod.data_off + cod.mh["fieldsFixups"]
    print(f"classCodeFixups: file 0x{ccf_file:x}..0x{ccf_end:x} count={len(entries)}")
    for idx, e in enumerate(entries):
        print(f"  ccf[{idx:3d}] cr=0x{e.cr_ofs:04x} n={len(e.offsets)} "
              f"first={[hex(x) for x in e.offsets[:4]]}")


def _round_trip_check(cod: "CodFile") -> None:
    """Re-parse the two tables and re-serialize to prove byte-identity."""
    rf_pos, rf_entries = _parse_routine_fixups(cod)
    ccf_entries = _parse_class_code_fixups(cod)
    rf_file = cod.data_off + cod.mh["routineFixups"]
    rf_end = cod.data_off + cod.mh["staticRoutineFixups"]
    ccf_file = cod.data_off + cod.mh["classCodeFixups"]
    ccf_end = cod.data_off + cod.mh["fieldsFixups"]
    rf_orig = bytes(cod.raw[rf_file:rf_end])
    ccf_orig = bytes(cod.raw[ccf_file:ccf_end])
    rf_new = _serialize_routine_fixups(rf_entries, rf_pos)
    ccf_new = _serialize_class_code_fixups(ccf_entries)
    ok1 = rf_new == rf_orig
    ok2 = ccf_new == ccf_orig
    print(f"routineFixups round-trip: {'OK' if ok1 else 'MISMATCH'} "
          f"(orig {len(rf_orig)} new {len(rf_new)})")
    if not ok1:
        # Show first diff
        for i, (a, b) in enumerate(zip(rf_orig, rf_new)):
            if a != b:
                print(f"  first diff at {i}: orig 0x{a:02x} new 0x{b:02x}")
                break
    print(f"classCodeFixups round-trip: {'OK' if ok2 else 'MISMATCH'} "
          f"(orig {len(ccf_orig)} new {len(ccf_new)})")
    if not ok2:
        for i, (a, b) in enumerate(zip(ccf_orig, ccf_new)):
            if a != b:
                print(f"  first diff at {i}: orig 0x{a:02x} new 0x{b:02x}")
                break


def _dump_routine_fixups(cod: CodFile) -> None:
    """Parse and dump the routineFixups table.

    Version-6 (file version >=76) uses AdvancedMemberRef (8 B header) +
    aliasesFlag payload: varint extent + varint delta list, aligned to 2 B."""
    raw = bytes(cod.raw)
    rf_ds = cod.mh["routineFixups"]
    srf_ds = cod.mh["staticRoutineFixups"]
    rf_file = cod.data_off + rf_ds
    rf_end = cod.data_off + srf_ds
    classrefs_ds = cod.mh["classRefs"]

    count_signed = struct.unpack_from("<h", raw, rf_file)[0]
    count = abs(count_signed)
    print(f"routineFixups: file 0x{rf_file:x}..0x{rf_end:x} "
          f"count={count_signed} (abs {count})")
    pos = rf_file + 2
    for idx in range(count):
        # 2-byte slack alignment of each entry relative to stream origin
        while pos & 1:
            pos += 1
        hdr_start = pos
        crOfs, nmOfs, tlOfs, atlOfs = struct.unpack_from("<HHHH", raw, pos)
        cr_ord = (crOfs - classrefs_ds) // 8
        pos += 8
        extent_pos = pos
        extent, pos = _read_uvarint(raw, pos)
        payload_end = pos + extent
        deltas = []
        cur = 0
        while pos < payload_end:
            d, pos = _read_uvarint(raw, pos)
            cur += d
            deltas.append(cur)
        print(f"  mbr[{idx:3d}]=0x{idx:02x} file=0x{hdr_start:x} "
              f"cr=0x{crOfs:04x}(ord 0x{cr_ord:x}) nm=0x{nmOfs:04x} "
              f"tl=0x{tlOfs:04x} atl=0x{atlOfs:04x} extent={extent} "
              f"n={len(deltas)} first={[hex(x) for x in deltas[:4]]}")
    print(f"end pos 0x{pos:x} ({'OK' if pos == rf_end else 'MISMATCH expected 0x%x' % rf_end})")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("infile", type=Path)
    ap.add_argument("-o", "--outfile", type=Path, default=None,
                    help="output cod path (required for mutations)")
    ap.add_argument("--add-classref", nargs=3, metavar=("MOD", "PKG", "CLS"),
                    help="append a classref entry; values parsed by int(x,0)")
    ap.add_argument("--classdef-ord", default="0",
                    help="classDef ordinal byte for new entry (default 0)")
    ap.add_argument("--dump", action="store_true", help="print header info")
    ap.add_argument("--dump-routine-fixups", action="store_true",
                    help="parse and dump the routineFixups table (aliases mode)")
    ap.add_argument("--dump-class-code-fixups", action="store_true",
                    help="parse and dump the classCodeFixups table")
    ap.add_argument("--round-trip-check", action="store_true",
                    help="verify parser/serializer are byte-exact")
    ap.add_argument("--redirect-call-site", action="store_true",
                    help="move a (classref,memberref) fixup pair "
                         "between entries; requires --from-class-ref, "
                         "--to-class-ref, --code-offset, --from-mbr-ord, "
                         "--to-mbr-ord")
    ap.add_argument("--from-class-ref", default=None)
    ap.add_argument("--to-class-ref",   default=None)
    ap.add_argument("--code-offset",    default=None)
    ap.add_argument("--from-mbr-ord",   default=None)
    ap.add_argument("--to-mbr-ord",     default=None)
    ap.add_argument("--to-mbr-nm",      default=None)
    ap.add_argument("--to-mbr-tl",      default=None)
    ap.add_argument("--to-mbr-atl",     default=None)
    ap.add_argument("--null-field-site", action="store_true",
                    help="neutralize a 'new Foo(); invokespecial Foo.<init>; "
                         "putfield F' sequence so it writes null to F.  Requires "
                         "--new-code-offset (new_lib operand slot), "
                         "--inv-code-offset (invokespecial_lib operand slot), "
                         "--new-cr (classref the new_lib targets), "
                         "--inv-mbr-ord (routineFixups ord of the ctor), "
                         "--seq-start, --seq-len (byte range to rewrite)")
    ap.add_argument("--new-code-offset", default=None)
    ap.add_argument("--inv-code-offset", default=None)
    ap.add_argument("--new-cr",          default=None)
    ap.add_argument("--inv-mbr-ord",     default=None)
    ap.add_argument("--seq-start",       default=None)
    ap.add_argument("--seq-len",         default=None)
    ap.add_argument("--code-write",      action="store_true",
                    help="overwrite bytes in code section; requires "
                         "--at <offset> and --bytes <hexstring>")
    ap.add_argument("--at",     default=None)
    ap.add_argument("--bytes",  default=None)
    args = ap.parse_args(argv)

    cod = CodFile(args.infile.read_bytes())

    did_mutation = False

    if args.dump or (not args.add_classref and not args.dump_routine_fixups
                     and not args.dump_class_code_fixups
                     and not args.round_trip_check
                     and not args.redirect_call_site
                     and not args.null_field_site
                     and not args.code_write):
        _dump(cod)

    if args.dump_routine_fixups:
        _dump_routine_fixups(cod)

    if args.dump_class_code_fixups:
        _dump_class_code_fixups(cod)

    if args.round_trip_check:
        _round_trip_check(cod)

    if args.redirect_call_site:
        req = ("from_class_ref", "to_class_ref", "code_offset",
               "from_mbr_ord", "to_mbr_ord")
        for k in req:
            if getattr(args, k) is None:
                ap.error(f"--redirect-call-site needs --{k.replace('_','-')}")
        hdr = None
        if args.to_mbr_nm or args.to_mbr_tl or args.to_mbr_atl:
            hdr = (0,
                   int(args.to_mbr_nm or "0", 0),
                   int(args.to_mbr_tl or "0", 0),
                   int(args.to_mbr_atl or "0", 0))
        redirect_call_site(
            cod,
            from_cr=int(args.from_class_ref, 0),
            to_cr=int(args.to_class_ref, 0),
            code_offset=int(args.code_offset, 0),
            from_mbr_ord=int(args.from_mbr_ord, 0),
            to_mbr_ord=int(args.to_mbr_ord, 0),
            to_mbr_hdr=hdr,
        )
        did_mutation = True
        print("redirect-call-site done")

    if args.null_field_site:
        req = ("new_code_offset", "inv_code_offset", "new_cr",
               "inv_mbr_ord", "seq_start", "seq_len")
        for k in req:
            if getattr(args, k) is None:
                ap.error(f"--null-field-site needs --{k.replace('_','-')}")
        new_code_ofs = int(args.new_code_offset, 0)
        inv_code_ofs = int(args.inv_code_offset, 0)
        new_cr = int(args.new_cr, 0)
        inv_mbr_ord = int(args.inv_mbr_ord, 0)
        seq_start = int(args.seq_start, 0)
        seq_len = int(args.seq_len, 0)
        # 1) remove classref fixup for the new_lib operand
        remove_fixup_offset_ccf(cod, new_cr, new_code_ofs)
        # 2) remove routineFixups for the invokespecial_lib ctor call
        remove_fixup_offset_rf(cod, inv_mbr_ord, inv_code_ofs)
        # 3) rewrite the byte sequence.  Layout: pad with 0xCC (nop), ending
        #    with aload_0 (0x3F) and aconst_null (0x22) so the subsequent
        #    (unchanged) putfield pops stack = (this, null).
        if seq_len < 2:
            ap.error("--seq-len must be >= 2")
        rewrite = bytearray(b"\xcc" * (seq_len - 2))
        rewrite.append(0x3f)   # aload_0
        rewrite.append(0x22)   # aconst_null
        _code_write(cod, seq_start, bytes(rewrite))
        did_mutation = True
        print(f"null-field-site done: nulled {seq_len} bytes at "
              f"0x{seq_start:x}..0x{seq_start+seq_len:x}")

    if args.code_write:
        if args.at is None or args.bytes is None:
            ap.error("--code-write needs --at and --bytes")
        off = int(args.at, 0)
        data = bytes.fromhex(args.bytes.replace(" ", ""))
        _code_write(cod, off, data)
        did_mutation = True
        print(f"code-write done: wrote {len(data)} bytes at 0x{off:x}")

    if args.add_classref:
        mod = int(args.add_classref[0], 0)
        pkg = int(args.add_classref[1], 0)
        cls = int(args.add_classref[2], 0)
        cdef = int(args.classdef_ord, 0)
        slot = cod.append_classref(mod, pkg, cls, cdef)
        print(f"added classref: mod=0x{mod:04x} pkg=0x{pkg:04x} "
              f"cls=0x{cls:04x} cdef=0x{cdef:02x} -> slot {slot}")
        did_mutation = True

    if did_mutation:
        print("after patch:")
        _dump(cod)
        if args.outfile is None:
            print("ERR: need -o to save result", file=sys.stderr)
            return 2
        cod.save(args.outfile)
        print(f"wrote {args.outfile} ({len(cod.raw)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
