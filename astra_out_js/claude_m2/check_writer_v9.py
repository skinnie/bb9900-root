"""Run with python3 -B. Synthetic inputs only. No image changes."""
import hashlib, json, sys, inspect
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

root = Path(__file__).resolve().parents[2]
src = root / 'astra_out_js/claude_m2'
sys.path[:0] = [str(root/'opencode_work'), str(src)]
import coddis
import m2_bbvm as vm

code = (src/'code_candidate_v9.bin').read_bytes()
digest = hashlib.sha256(code).hexdigest()
assert digest == json.loads((src/'m2_candidate_v9_manifest.json').read_text())['sha256']
print(digest)
# Add the missing stream invoke to the interpreter in memory only.
body = inspect.getsource(vm.BBVM).replace('5_000_000', '25_000_000')
needle = "            elif name == 'invokevirtual_short':"
assert body.count(needle) == 1
exec(body.replace(needle, """            elif name == 'invokevirtual':
                assert raw == bytes.fromhex('01 05 00 04')
                n, off, buf, sink = st.pop(), st.pop(), st.pop(), st.pop()
                assert 0 <= off <= off+n <= len(buf)
                sink.append(bytes(buf[off:off+n]))
""" + needle).replace('op = code[pc]', '''assert len(st) <= code[base-1 if base != 0x5df9 else 0x5d14]
            op = code[pc]'''), vm.__dict__)

key, salt = bytes(range(16)), bytes(range(4))
aes = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
def run(base, args):
    machine = vm.BBVM(aes.update)
    machine.vtable = {12:lambda *_:4, 31:lambda *_:object(),
                      30:lambda *_:salt, 4:lambda iv,_:iv}
    machine.statics = {(13,0x2790):(lambda a:run(0x2790,a),3),
                       (18,0x510c):(lambda a:run(0x510c,a),3)}
    return machine.run(code, base, code[0x5d12 if base==0x5df9 else base-3], args)

for n in [16,0,1,15,17,31,32,255,4048,4063,4064,4080]:
    seq = (0 if n==16 else n+1).to_bytes(8,'big')
    pt = bytes(i%251 for i in range(n))
    hdr = bytes.fromhex('16 03 03')
    aad = seq + hdr + n.to_bytes(2,'big')
    sink = []
    run(0x5df9,[{24:sink,28:{}},22,b'xx'+pt,2,n,0,None,None,n,bytearray(aad+bytes(n))])
    sealed = AESGCM(key).encrypt(salt+seq,pt,aad)
    assert len(sink)==2 and sink[0]==hdr+(n+24).to_bytes(2,'big') and sink[1][:8]==seq
    assert sink[1][8:-16]==sealed[:-16]
    print(n, 'tag matches',sink[1][-16:]==sealed[-16:])
