import socket, ssl, sys, traceback
port=int(sys.argv[1]); cipher=sys.argv[2]; cert=sys.argv[3]; key=sys.argv[4]
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version=ssl.TLSVersion.TLSv1_2; ctx.maximum_version=ssl.TLSVersion.TLSv1_2
ctx.set_ciphers(cipher+':@SECLEVEL=0')
ctx.load_cert_chain(cert,key)
print('listening',port,cipher,flush=True)
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',port)); s.listen(8)
while True:
    try: c,a=s.accept()
    except Exception as e: print('accept',e,flush=True); continue
    try:
        c.settimeout(25); sc=ctx.wrap_socket(c,server_side=True)
        print('TLS_OK',a,sc.version(),sc.cipher(),flush=True)
        try:
            d=b''
            while b'\r\n\r\n' not in d and len(d)<8192:
                ch=sc.recv(4096)
                if not ch: break
                d+=ch
            print('REQ',a,repr(d[:120]),flush=True)
        except Exception as e: print('REQ_ERR',a,repr(e),flush=True)
        sc.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nAccess-Control-Allow-Origin: *\r\nConnection: close\r\n\r\nOK')
        try: sc.unwrap()
        except Exception: pass
    except Exception as e:
        print('TLS_ERR',a,repr(e),flush=True)
    try: c.close()
    except Exception: pass
