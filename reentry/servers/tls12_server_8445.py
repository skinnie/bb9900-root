#!/usr/bin/env python3
"""Local TLS 1.2 test server (AES128-SHA) for the /reentry plain probe."""
import os, socket, ssl, traceback

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
PORT = int(os.environ.get('PORT', '8445'))
CERT = os.environ.get('CERT', os.path.join(BASE, 'certs', 'server.pem'))
KEY = os.environ.get('KEY', os.path.join(BASE, 'certs', 'server.key'))

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.maximum_version = ssl.TLSVersion.TLSv1_2
ctx.set_ciphers('AES128-SHA:@SECLEVEL=0')
ctx.load_cert_chain(CERT, KEY)
print('listening', PORT, 'ciphers', ctx.get_ciphers()[:3], flush=True)

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', PORT))
s.listen(8)
while True:
    try:
        c, a = s.accept()
    except Exception as e:
        print('accept', e, flush=True); continue
    print('accept', a, flush=True)
    try:
        c.settimeout(25)
        sc = ctx.wrap_socket(c, server_side=True)
        print('TLS_OK', a, sc.version(), sc.cipher(), flush=True)
        sc.settimeout(15)
        data = b''
        try:
            while b'\r\n\r\n' not in data and len(data) < 8192:
                chunk = sc.recv(4096)
                if not chunk:
                    break
                data += chunk
                print('REQ_CHUNK', a, repr(chunk[:120]), flush=True)
            print('REQ_FULL', a, repr(data[:400]), flush=True)
        except Exception as e:
            print('REQ_ERR', a, repr(e), flush=True)
        sc.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\nOK')
        print('SENT_OK', a, flush=True)
        try:
            print('CLOSE', sc.unwrap(), a, flush=True)
        except Exception as e:
            print('CLOSE_ERR', a, repr(e), flush=True)
    except Exception as e:
        print('TLS_ERR', a, repr(e), flush=True)
        traceback.print_exc()
    try:
        c.close()
    except Exception:
        pass
