#!/usr/bin/env python3
"""1098 net_rim_crypto-10 data-section round-trip tool (offline, read-only).

Parses and re-serializes the three routine-fixup tables (routineFixups / staticRoutineFixups /
virtualRoutineFixups) of crypto-10's data section, proving a byte-identical no-op round-trip,
and supports surgically registering new invokevirtual use-sites under a given member index.

VERIFIED COD v6 fixup encoding (crypto-10, 7.1.0.1098):
  data_start = 44 + codeSize(52996) = 53040 ; dataSize = 31784 (loaded) ; +680 trailing (signature).
  mini-header table offsets are data-relative. routine-fixup tables at data-rel:
     routineFixups=24150  staticRoutineFixups=25528  virtualRoutineFixups=26660  (ends at classCodeFixups=30060)
  table = u16 count; then per member (2-byte aligned):
     AdvancedMemberRef = 8 bytes (u16 classRef, nameId, typeList, advTypeList)
     entry  = varint byteLen (LEB128 little, 7 bits/byte, 0x80=continue)
              + byteLen bytes of delta-coded varint use-site offsets (cumulative, ascending)
  use-site offset = the invokevirtual OPERAND offset in the code section (opcode `01` sits at offset-1).
  Proven: virtualRoutineFixups parses to exactly 183 members ending at 30060; readByte(member 31)
  use-sites 12/12 land on `01 ff` in code.bin; no-op re-serialize is byte-identical.
"""
import struct, sys, os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
COD = ROOT / "crypto_orig_sibs" / "net_rim_crypto-10.cod"
DATA_START = 53040
TABLES = {"routineFixups": 24150, "staticRoutineFixups": 25528, "virtualRoutineFixups": 26660}
NEXT_TABLE_REL = 30060  # classCodeFixups; virtualRoutineFixups must still end here after a no-op


def rd_varint(buf, p):
    i = j = 0
    while True:
        k = buf[p]; p += 1
        i = ((k & 0x7f) << j) + i; j += 7
        if not (k & 0x80):
            break
    return i, p


def wr_varint(v):
    out = bytearray()
    while True:
        b = v & 0x7f; v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b); break
    return bytes(out)


def parse_table(buf, rel):
    fo = DATA_START + rel
    cnt = struct.unpack_from("<H", buf, fo)[0]
    p = fo + 2
    members = []
    for _ in range(cnt):
        if (p - fo) & 1:  # align 2 relative to table start (== file, table starts even)
            p += 1
        ref = buf[p:p + 8]; p += 8
        bl, p = rd_varint(buf, p)
        endp = p + bl; cur = 0; offs = []
        while p < endp:
            d, p = rd_varint(buf, p); cur += d; offs.append(cur)
        members.append([ref, offs])
    if (p - fo) & 1:
        p += 1
    return cnt, fo, p, members


def serialize_table(cnt, members):
    out = bytearray(struct.pack("<H", cnt))
    for ref, offs in members:
        if len(out) & 1:
            out.append(0)
        out += ref
        body = bytearray(); cur = 0
        for o in sorted(offs):
            body += wr_varint(o - cur); cur = o
        out += wr_varint(len(body)) + bytes(body)
    if len(out) & 1:
        out.append(0)
    return bytes(out)


def noop_proof(buf):
    ok = True
    for name, rel in TABLES.items():
        cnt, fo, end, members = parse_table(buf, rel)
        reser = serialize_table(cnt, members)
        same = reser == buf[fo:end]
        print(f"  {name}: count={cnt} bytes={end-fo} noop_identical={same}")
        ok = ok and same
    # virtual table must end exactly at classCodeFixups
    _, _, vend, _ = parse_table(buf, TABLES["virtualRoutineFixups"])
    print(f"  virtual table ends at data-rel {vend-DATA_START} (expect {NEXT_TABLE_REL}): "
          f"{vend-DATA_START==NEXT_TABLE_REL}")
    return ok


def register_sites(members, member_index, new_operand_offsets):
    """Add use-sites (code operand offsets) under a member; returns bytes added (growth)."""
    before = len(serialize_table(len(members), members))
    members[member_index][1] = sorted(set(members[member_index][1]) | set(new_operand_offsets))
    after = len(serialize_table(len(members), members))
    return after - before


# ---------------------------------------------------------------------------
# classCodeFixups table (b9/c2/c0 ffff class-reference load-time fixups)
# ---------------------------------------------------------------------------
# VERIFIED (crypto-10, 7.1.0.1098): data-rel 30060 (file 0x1449c), immediately
# after virtualRoutineFixups. Format (no-op re-serialize byte-identical, 1115 B):
#   u16 count (=51)
#   per entry (2-byte aligned to table start):
#     u16 classRefOffset  -- code-section offset of the classref descriptor
#                            (crypto-10 classref table 0x5a16..0x5e56; ord = (off-0x5a16)/8)
#     varint byteLen
#     byteLen bytes of delta-coded varint use-site OPERAND offsets (ascending)
#   use-site operand offset o: opcode at o-1 is b9 (new_lib) / c2 (checkcast) /
#     c0 (instanceof); bytes at o,o+1 == ff ff (the classref placeholder).
# Known classrefs: String = 0x5a66 (ord 0x0a), DataBuffer = 0x5b06 (ord 0x1e).
CLASSCODE_FIXUPS_REL = 30060


def parse_classcode(buf):
    """Return (count, file_offset, end_file_offset, entries=[[classRefOffset, [site,...]], ...])."""
    fo = DATA_START + CLASSCODE_FIXUPS_REL
    cnt = struct.unpack_from("<H", buf, fo)[0]
    p = fo + 2
    entries = []
    for _ in range(cnt):
        if (p - fo) & 1:
            p += 1
        cref = struct.unpack_from("<H", buf, p)[0]; p += 2
        bl, p = rd_varint(buf, p)
        endp = p + bl; cur = 0; offs = []
        while p < endp:
            d, p = rd_varint(buf, p); cur += d; offs.append(cur)
        entries.append([cref, offs])
    if (p - fo) & 1:
        p += 1
    return cnt, fo, p, entries


def serialize_classcode(entries):
    out = bytearray(struct.pack("<H", len(entries)))
    for cref, offs in entries:
        if len(out) & 1:
            out.append(0)
        out += struct.pack("<H", cref)
        body = bytearray(); cur = 0
        for o in sorted(offs):
            body += wr_varint(o - cur); cur = o
        out += wr_varint(len(body)) + bytes(body)
    if len(out) & 1:
        out.append(0)
    return bytes(out)


def classcode_noop_proof(buf):
    cnt, fo, end, entries = parse_classcode(buf)
    same = serialize_classcode(entries) == buf[fo:end]
    print(f"  classCodeFixups: count={cnt} bytes={end-fo} noop_identical={same}")
    return same


def repoint_classref(entries, from_site, to_site, to_classref=None):
    """Size-neutral: move use-site `from_site` to `to_site`; if to_classref given, move it
    into that classref's entry (else keep in its current entry). Returns byte delta of the table."""
    before = len(serialize_classcode(entries))
    src = None
    for cref, offs in entries:
        if from_site in offs:
            offs.remove(from_site); src = cref; break
    if src is None:
        raise KeyError(f"site {from_site:#x} not found")
    tgt = to_classref if to_classref is not None else src
    for e in entries:
        if e[0] == tgt:
            e[1] = sorted(set(e[1]) | {to_site}); break
    else:
        raise KeyError(f"classref {tgt:#x} not an entry")
    return len(serialize_classcode(entries)) - before


if __name__ == "__main__":
    buf = COD.read_bytes()
    print(f"COD {COD} size={len(buf)} dataStart={DATA_START} dataSize=31784")
    print("no-op round-trip proof:")
    ok = noop_proof(buf)
    ok = classcode_noop_proof(buf) and ok
    print("ALL byte-identical:", ok)


# ---------------------------------------------------------------------------
# Combined M1 data patch (existing handlers): net-zero fixup repoints.
# virtualRoutineFixups: replace dead DH/WTLS use-sites with cave read/write sites
# (per member, found by dead-site membership). classCodeFixups: DataBuffer + 2 String
# repoints. STRICT: each table must re-serialize to the SAME byte length or we raise
# (the size-neutral constraint forbids growth without explicit approval).
# ---------------------------------------------------------------------------
_VRT_GROUPS = [
    ([0x25d2, 0x25d8, 0x25ed, 0x25f3], [0x4007, 0x400d, 0x4013, 0x4019], "member59 readUnsignedByte"),
    ([0x25e8], [0x4024], "member58 readFully"),
    ([0xacdd, 0xafd4], [0xbe77, 0xbefb], "member52 write(int)"),
    ([0xc330], [0xbf02], "member53 write(byte[])"),
]
_CC_REPOINTS = [
    (0xacd0, 0xbe6a, 0x5b06, "DataBuffer in-place"),
    (0xad78, 0x402c, 0x5a66, "String move #1 (ske)"),
    (0xae9e, 0xbe86, 0x5a66, "String move #2 (cke)"),
]


# verifyCert cave window: any cave target here is ske-relative and shifts when cave_ext grows.
_VC_WIN = (0x3f71, 0x4142)
_SKE_BASE0 = 0x4005


def _shift(off, delta):
    return off + delta if _VC_WIN[0] <= off < _VC_WIN[1] else off


def apply_combined_patch(buf, ske_base=_SKE_BASE0):
    log = []
    delta = ske_base - _SKE_BASE0     # shift for ske-relative cave sites (cave_ext grew -> ske moved right)
    rel = TABLES["virtualRoutineFixups"]
    cnt, fo, end, members = parse_table(buf, rel)
    orig_len = end - fo
    for dead, cave0, lbl in _VRT_GROUPS:
        cave = [_shift(c, delta) for c in cave0]
        hits = [i for i, (ref, offs) in enumerate(members) if dead[0] in offs]
        if not hits:
            raise KeyError("%s: dead site %#x not registered under any member" % (lbl, dead[0]))
        mi = hits[0]
        offs = members[mi][1]
        for d in dead:
            if d not in offs:
                raise KeyError("%s: dead site %#x missing" % (lbl, d))
            offs.remove(d)
        for c in cave:
            offs.append(c)
        members[mi][1] = sorted(set(offs))
        log.append("vrt %s member[%d] -%s +%s" % (lbl, mi, [hex(x) for x in dead], [hex(x) for x in cave]))
    reser = serialize_table(cnt, members)
    if len(reser) != orig_len:
        raise AssertionError("virtualRoutineFixups NOT net-zero: %d vs %d (delta %+d)"
                             % (len(reser), orig_len, len(reser) - orig_len))
    buf[fo:end] = reser

    cnt2, fo2, end2, entries = parse_classcode(buf)
    orig2 = end2 - fo2
    for frm, to0, cref, lbl in _CC_REPOINTS:
        to = _shift(to0, delta)
        repoint_classref(entries, frm, to, to_classref=cref)
        log.append("classcode %s: %#x -> %#x (classref %#x)" % (lbl, frm, to, cref))
    reser2 = serialize_classcode(entries)
    if len(reser2) != orig2:
        raise AssertionError("classCodeFixups NOT net-zero: %d vs %d (delta %+d)"
                             % (len(reser2), orig2, len(reser2) - orig2))
    buf[fo2:end2] = reser2
    return buf, log
