#!/usr/bin/env python3
"""Extract the logical 7.1.0.342 net_rim_crypto-10 code/data sections from the chevka payload.

The raw payload contains two interleaved/foreign gaps inside the module image:
  code: 0x1000 bytes starting at logical code offset 0x0e6f
  data: 0x3000 bytes starting at logical data offset 0x0b0c
These are omitted in the runtime-loaded image and are spliced out here.
"""
import struct
from pathlib import Path

ROOT = Path('/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack')
PAYLOAD = ROOT / 'chevka_extract/chevka_payload.bin'
OUT = ROOT / 'tls342'

CODE_START = 0xb966b08
CODE_SIZE = 0xd108
CODE_GAP_OFF = 0x0e6f
CODE_GAP_LEN = 0x1000
DATA_START = 0xe16ce6c
DATA_RAW_SIZE = 0x8fac
DATA_GAP_OFF = 0x0b0c
DATA_GAP_LEN = 0x3000
TIMESTAMP = 0x4f5bee76

def main():
    d = PAYLOAD.read_bytes()
    code = d[CODE_START:CODE_START+CODE_GAP_OFF] + d[CODE_START+CODE_GAP_OFF+CODE_GAP_LEN:CODE_START+CODE_SIZE+CODE_GAP_LEN]
    assert len(code) == CODE_SIZE
    data_raw = d[DATA_START:DATA_START+DATA_RAW_SIZE]
    data = data_raw[:DATA_GAP_OFF] + data_raw[DATA_GAP_OFF+DATA_GAP_LEN:]
    assert len(data) == DATA_RAW_SIZE - DATA_GAP_LEN
    (OUT / 'net_rim_crypto-10_342_code.bin').write_bytes(code)
    (OUT / 'net_rim_crypto-10_342_data.bin').write_bytes(data)

    hdr = bytearray(44)
    struct.pack_into('<I', hdr, 0x00, 0xffffc0de)
    struct.pack_into('<I', hdr, 0x0c, TIMESTAMP)
    struct.pack_into('<H', hdr, 0x18, 0x001f)
    struct.pack_into('<H', hdr, 0x1a, 0xffff)
    struct.pack_into('<I', hdr, 0x1c, 0xffffffff)
    struct.pack_into('<I', hdr, 0x20, 0xffffffff)
    struct.pack_into('<H', hdr, 0x24, 0x004f)
    struct.pack_into('<H', hdr, 0x26, len(code))
    struct.pack_into('<H', hdr, 0x28, len(data))
    struct.pack_into('<H', hdr, 0x2a, 0x004d)
    (OUT / 'net_rim_crypto-10_342_logical.cod').write_bytes(bytes(hdr) + code + data)

    # key method offsets in logical code section (from classdefs/type tables)
    notes = {
        'code_size': len(code), 'data_size': len(data),
        'TLSHandshakeProtocol_codestart': 0x8156, 'TLSHandshakeProtocol_codeend': 0x886e,
        'finished_off': 0x836d,
        'class29_routine_offsets': [0x816c,0x821c,0x836d,0x851e,0x8768,0x87ec,0x882a,0x8839,0x884a],
        'TLSPRF_range': [0x886e,0x89db], 'TLSP_hash_range': [0x89db,0x8be3],
        'TLSRecordProtocol_range': [0x8be3,0x8ce8],
        'marker_data_off': 0x3d8c,
    }
    import json
    (OUT / 'layout_342.json').write_text(json.dumps(notes, indent=2)+'\n')
    print('wrote', OUT / 'net_rim_crypto-10_342_logical.cod')
    print('code', hex(len(code)), 'data', hex(len(data)))

if __name__ == '__main__':
    main()
