#!/usr/bin/env python3
"""Capture-only raw server used by stage_snitrust's :8444 CAP probe.

Uses only the Python standard library: it reads the ClientHello, replies with a
synthetic ServerHello/Certificate/ServerHelloDone for suite 002F, and logs the
client's follow-up records (CKE / CCS / Finished).  It is a diagnostic probe;
the stage's CAP beacon is expected to fail/ERR because this server never
completes a real handshake.
"""
import os, socket, ssl, struct, time, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
PORT = int(os.environ.get('PORT', '8444'))
CERT = os.environ.get('CERT', os.path.join(BASE, 'certs', 'server.pem'))
LOG = os.environ.get('CAPTURE_LOG', os.path.join(BASE, 'web', 'capture.log'))

cert_pem = open(CERT, 'rb').read()
cert_der = ssl.PEM_cert_to_DER_cert(cert_pem.decode('ascii'))
print('cert der', len(cert_der), flush=True)

def log(s):
    with open(LOG, 'a') as f:
        f.write(s + '\n')
    print(s, flush=True)

def tls_record(ct, payload, ver=b'\x03\x03'):
    return bytes([ct]) + ver + struct.pack('>H', len(payload)) + payload

def hs_record(hstype, body):
    msg = bytes([hstype]) + len(body).to_bytes(3, 'big') + body
    return tls_record(22, msg), msg

def recv_exact(c, n):
    b = b''
    while len(b) < n:
        p = c.recv(n - len(b))
        if not p:
            raise EOFError('eof')
        b += p
    return b

def recv_record(c):
    h = recv_exact(c, 5)
    ct = h[0]; ver = h[1:3]; ln = struct.unpack('>H', h[3:5])[0]
    payload = recv_exact(c, ln) if ln else b''
    return ct, ver, payload, h + payload

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('0.0.0.0', PORT))
s.listen(8)
s.settimeout(1.0)
print('RAW TLS capture listening', PORT, flush=True)
log('=== server start %s ===' % datetime.datetime.now())
while True:
    try:
        c, a = s.accept()
    except socket.timeout:
        continue
    except Exception as e:
        print('accept', e, flush=True); continue
    log('CONN %s %s' % (a, datetime.datetime.now()))
    try:
        c.settimeout(15)
        ct, ver, payload, raw = recv_record(c)
        log('RECV1 type=%d ver=%s len=%d hex=%s' % (ct, ver.hex(), len(payload), raw.hex()))
        if ct != 22 or payload[0] != 1:
            log('not clienthello'); c.close(); continue
        ch_hs_len = int.from_bytes(payload[1:4], 'big')
        ch_body = payload[4:4 + ch_hs_len]
        client_ver = ch_body[0:2]; client_random = ch_body[2:34]
        sid_len = ch_body[34]; pos = 35 + sid_len
        cs_len = struct.unpack('>H', ch_body[pos:pos + 2])[0]; pos += 2
        suites = ch_body[pos:pos + cs_len]; pos += cs_len
        comp_len = ch_body[pos]; pos += 1 + comp_len
        ext = b''
        if pos + 2 <= len(ch_body):
            el = struct.unpack('>H', ch_body[pos:pos + 2])[0]
            ext = ch_body[pos + 2:pos + 2 + el]
        log('CLIENT_HELLO cv=%s random=%s cs_len=%d suites=%s comp=%s ext=%s' % (
            client_ver.hex(), client_random.hex(), cs_len, suites.hex(),
            ch_body[pos - comp_len:pos].hex(), ext.hex()))
        server_random = bytes.fromhex('11' * 32)
        sh_body = b'\x03\x03' + server_random + b'\x00' + b'\x00\x2f' + b'\x00' + b'\x00\x05' + b'\xff\x01\x00\x01\x00'
        sh_rec, sh_msg = hs_record(2, sh_body)
        c.sendall(sh_rec)
        log('SEND ServerHello ' + sh_rec.hex())
        cert_list = len(cert_der).to_bytes(3, 'big') + cert_der
        cert_body = len(cert_list).to_bytes(3, 'big') + cert_list
        cert_rec, cert_msg = hs_record(11, cert_body)
        c.sendall(cert_rec)
        log('SEND Certificate ' + cert_rec.hex())
        shd_rec, shd_msg = hs_record(14, b'')
        c.sendall(shd_rec)
        log('SEND ServerHelloDone ' + shd_rec.hex())
        cnt = 0
        while True:
            try:
                ct, ver, payload, raw = recv_record(c)
            except Exception as e:
                log('RECV_END ' + repr(e)); break
            cnt += 1
            log('RECV%d type=%d ver=%s len=%d hex=%s' % (cnt, ct, ver.hex(), len(payload), raw.hex()))
            if ct == 22 and len(payload) >= 4 and payload[0] == 16:
                pass
            elif ct == 20:
                log('CCS')
            elif ct == 22:
                log('ENCRYPTED_HANDSHAKE_RECORD')
                break
        c.close()
    except Exception as e:
        log('CONN_ERR ' + repr(e))
        try:
            c.close()
        except Exception:
            pass
