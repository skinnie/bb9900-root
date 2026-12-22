#!/usr/bin/env python3 -u
"""Build v10: v9 + zero SFI header count u16s at payload 0x2AC..0x2AF (SFI 0x2B4/0x2B6)."""
import zlib, sys, os
SRC='autoloader_patched_v9_opencode.exe'; DST='autoloader_patched_v10_opencode.exe'
PE_SIZE=7113728; BLOB_OFF=PE_SIZE+40
COUNTS_OFF=0x2AC
def main():
    data=open(SRC,'rb').read(); orig=len(data)
    dec=bytearray(zlib.decompress(data[BLOB_OFF:].rstrip(b'\x00')))
    cur=bytes(dec[COUNTS_OFF:COUNTS_OFF+8])
    print('counts field @0x2AC:', cur.hex())
    if cur != bytes.fromhex('420017009a010c00'):
        print('UNEXPECTED header bytes, abort'); return 1
    # zero first two u16 (0x0042, 0x0017) as Test A intended; keep 0x019a,0x000c
    mode=os.environ.get('V10_MODE','two')
    if mode=='all':
        dec[COUNTS_OFF:COUNTS_OFF+8]=b'\x00'*8
    else:
        dec[COUNTS_OFF:COUNTS_OFF+4]=b'\x00'*4
    patched=bytes(dec)
    co=zlib.compressobj(9,zlib.DEFLATED,15,8); blob=co.compress(patched)+co.flush()
    print('new blob',len(blob),'orig stripped',len(data[BLOB_OFF:].rstrip(b'\x00')))
    out=bytearray(data[:BLOB_OFF])+bytearray(blob)
    if len(out)>orig: print('TOO LARGE'); return 2
    out+=b'\x00'*(orig-len(out))
    open(DST,'wb').write(out)
    d2=open(DST,'rb').read(); dd=zlib.decompress(d2[BLOB_OFF:].rstrip(b'\x00'))
    print('wrote',DST,len(d2),'counts=',dd[COUNTS_OFF:COUNTS_OFF+8].hex(),'mode',mode)
    for off,exp in [(0x1AC478,'0100a0e31eff2fe1'),(0x1AD438,'0100a0e31eff2fe1'),(0x18D21C,'0000a0e31eff2fe1'),(0x1ACEAC,'0100a0e31eff2fe1')]:
        print(' patch',hex(off),dd[off:off+8].hex(),'OK' if dd[off:off+8].hex()==exp else 'BAD')
    return 0
if __name__=='__main__': sys.exit(main())
