#!/usr/bin/env python3
"""Execute-validate readGcmOpen (GCM read handler core) against an AES-GCM oracle:
correct decrypt + seq increment + constant-time tag tamper-rejection. Requires
pycryptodome. The read handler is pure array crypto, so unlike the stream-coupled write
handler it is fully executable in the extended BBVM (field/vtable/static/arraycopy mocks)."""
import sys, os, struct, random
sys.path[:0] = ['/tmp/opencode/claude_m2', '/tmp/opencode']
import m2_handlers as H, m2_gcm_routines as R, m2_bbvm
from m2_validate import aes_ecb
from Crypto.Cipher import AES as _A

tag_code = H.build_read_gcm_tag(); core = H.build_read_gcm_open_core()
ctr_code = R.build_ctr_method(); gh_code = R.build_ghash_method()

def make_vm(key):
    vm = m2_bbvm.BBVM(aes_fn=aes_ecb(key))
    vm.vtable[32] = lambda r, a: r['engine']; vm.vtable[30] = lambda r, a: r['ivobj']; vm.vtable[4] = lambda r, a: r['data']
    vm.statics[(0x0d, 0x2790)] = ((lambda a: (m2_bbvm.BBVM(aes_fn=aes_ecb(key)).run(ctr_code, 0, 10, [a[0], a[1], a[2]]), None)[1]), 3)
    vm.statics[(0x12, 0x5130)] = ((lambda a: (m2_bbvm.BBVM(aes_fn=aes_ecb(key)).run(gh_code, 0, 12, [a[0], a[1], a[2]]), None)[1]), 3)
    vm.statics[(0x1b, 0x7243)] = ((lambda a: (make_vm(key).run(tag_code, 0, 20, [a[0], a[1], a[2]]), None)[1]), 3)  # readGcmTag
    return vm

def seal(key, iv4, seq, typ, ver, pt):
    nonce = iv4 + struct.pack('>Q', seq)
    aad = struct.pack('>Q', seq) + bytes([typ, ver >> 8, ver & 0xff]) + struct.pack('>H', len(pt))
    c = _A.new(key, _A.MODE_GCM, nonce=nonce, mac_len=16); c.update(aad)
    ct, tag = c.encrypt_and_digest(pt); return struct.pack('>Q', seq) + ct + tag

def mkthis(iv4, seq, typ, ver):
    return {5: seq, 8: bytearray([typ, ver >> 8, ver & 0xff, 0, 0]), 27: {'engine': object(), 'ivobj': {'data': bytearray(iv4)}}}

def main(N=30):
    ok = tam = 0
    for t in range(N):
        key = os.urandom(16); iv4 = os.urandom(4); seq = random.randint(0, 70000); typ = 23; ver = 0x0303
        pt = os.urandom(random.randint(0, 96)); wire = seal(key, iv4, seq, typ, ver, pt)
        this = mkthis(iv4, seq, typ, ver); body = bytearray(wire)
        ret = make_vm(key).run(core, 0, 21, [this, body, None])
        assert ret == len(pt) and bytes(body[:len(pt)]) == pt and this[5] == seq + 1, f"decrypt t{t} ret{ret}"
        ok += 1
        w2 = bytearray(wire); w2[random.randrange(len(w2))] ^= (1 << random.randrange(8))
        assert make_vm(key).run(core, 0, 21, [mkthis(iv4, seq, typ, ver), w2, None]) == -1, f"tamper t{t}"
        tam += 1
    print(f"SPLIT read (readGcmTag {len(tag_code)}B@0x7243 + readGcmOpen {len(core)}B@0x2605) EXECUTED vs AES-GCM oracle: decrypt+seq++ {ok}/{N}, tamper-reject {tam}/{N} -> PASS")

if __name__ == '__main__':
    main()
