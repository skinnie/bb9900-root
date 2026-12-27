#!/usr/bin/env python3
"""Local SNI-required TLS 1.2 test server (AES128-SHA) used by the /reentry stages."""
import os, socket, ssl

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
PORT = int(os.environ.get('PORT', '8443'))
CERT = os.environ.get('CERT', os.path.join(BASE, 'certs', 'server_sni.pem'))
KEY = os.environ.get('KEY', os.path.join(BASE, 'certs', 'server_sni.key'))

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
ctx.maximum_version = ssl.TLSVersion.TLSv1_2
ctx.set_ciphers('AES128-SHA:@SECLEVEL=0')
ctx.load_cert_chain(CERT, KEY)

def cb(sslsock, server_name, initial_ctx):
    print('SNI_CB', repr(server_name), 'cipher_set', flush=True)
    if not server_name:
        raise ssl.SSLError(ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME, 'SNI required')

ctx.set_servername_callback(cb)
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', PORT))
s.listen(8)
print('sni server listening', PORT, flush=True)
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
        sc.settimeout(10)
        try:
            d = sc.recv(4096)
            print('REQ', a, repr(d[:200]), flush=True)
        except Exception as e:
            print('REQ_ERR', a, repr(e), flush=True)
        sc.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\nOK')
        print('SENT', a, flush=True)
    except Exception as e:
        print('TLS_ERR', a, repr(e), flush=True)
    try:
        c.close()
    except Exception:
        pass
