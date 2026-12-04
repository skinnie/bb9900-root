#!/usr/bin/env python3
"""TCP proxy: listen on 0.0.0.0:5005 and forward to NAS 100.93.128.18:5005 via Tailscale."""
import socket, threading, sys

LISTEN = ("0.0.0.0", 5005)
TARGET = ("100.93.128.18", 5005)

def relay(src, dst, label):
    try:
        while True:
            data = src.recv(8192)
            if not data:
                break
            dst.sendall(data)
    except Exception:
        pass
    finally:
        try: src.close()
        except: pass
        try: dst.close()
        except: pass

def handle(client, addr):
    print(f"[+] {addr[0]}:{addr[1]} -> {TARGET[0]}:{TARGET[1]}")
    try:
        remote = socket.create_connection(TARGET, timeout=10)
        threading.Thread(target=relay, args=(client, remote, "c->r"), daemon=True).start()
        relay(remote, client, "r->c")
    except Exception as e:
        print(f"[-] {addr[0]}:{addr[1]}: {e}")
        try: client.close()
        except: pass

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(LISTEN)
srv.listen(5)
print(f"NAS proxy listening on {LISTEN[0]}:{LISTEN[1]} -> {TARGET[0]}:{TARGET[1]}")
while True:
    c, a = srv.accept()
    threading.Thread(target=handle, args=(c, a), daemon=True).start()
