#!/usr/bin/env python3
"""BB 9900 SOCKS5 Proxy — route BB traffic through Tailscale via NAS.

Runs on the NAS (or any Tailscale-connected machine). The BB 9900 connects
to this proxy via WiFi. The proxy routes connections through the host's
network stack, which includes Tailscale routes.

No authentication (runs on trusted LAN only).

Usage:
    python3 bb_socks_proxy.py [--port 1080] [--bind 0.0.0.0]

On the BB 9900, apps that support SOCKS can point to <host>:1080.
For HTTP traffic, use bb_https_proxy.py instead (BB browser uses HTTP proxy).
"""

import argparse
import select
import socket
import struct
import sys
import threading


def handle_client(client):
    try:
        _handle(client)
    except Exception as e:
        sys.stderr.write("Error: %s\n" % e)
    finally:
        client.close()


def _handle(client):
    # SOCKS5 greeting
    ver, nmethods = struct.unpack('!BB', _recv(client, 2))
    if ver != 5:
        return
    methods = _recv(client, nmethods)
    # No auth
    client.sendall(struct.pack('!BB', 5, 0))

    # Request
    ver, cmd, _, atyp = struct.unpack('!BBBB', _recv(client, 4))
    if ver != 5 or cmd != 1:  # only CONNECT
        client.sendall(struct.pack('!BBBBIH', 5, 7, 0, 1, 0, 0))
        return

    if atyp == 1:  # IPv4
        addr = socket.inet_ntoa(_recv(client, 4))
    elif atyp == 3:  # Domain
        alen = struct.unpack('!B', _recv(client, 1))[0]
        addr = _recv(client, alen).decode('ascii')
    elif atyp == 4:  # IPv6
        addr = socket.inet_ntop(socket.AF_INET6, _recv(client, 16))
    else:
        client.sendall(struct.pack('!BBBBIH', 5, 8, 0, 1, 0, 0))
        return

    port = struct.unpack('!H', _recv(client, 2))[0]

    try:
        remote = socket.create_connection((addr, port), timeout=10)
    except Exception as e:
        sys.stderr.write("Connect failed %s:%d: %s\n" % (addr, port, e))
        client.sendall(struct.pack('!BBBBIH', 5, 5, 0, 1, 0, 0))
        return

    # Success — always reply with 0.0.0.0:0 as bind address
    client.sendall(struct.pack('!BBBBIH', 5, 0, 0, 1, 0, 0))

    sys.stderr.write("CONNECT %s:%d\n" % (addr, port))

    # Relay
    _relay(client, remote)
    remote.close()


def _recv(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("short read")
        buf += chunk
    return buf


def _relay(a, b):
    a.setblocking(False)
    b.setblocking(False)
    while True:
        readable, _, _ = select.select([a, b], [], [a, b], 60)
        if not readable:
            break
        dead = False
        for s in readable:
            other = b if s is a else a
            try:
                data = s.recv(65536)
                if not data:
                    dead = True; break
                other.sendall(data)
            except BlockingIOError:
                pass
            except Exception:
                dead = True; break
        if dead:
            break


def main():
    p = argparse.ArgumentParser(description='BB 9900 SOCKS5 Proxy')
    p.add_argument('--port', type=int, default=1080)
    p.add_argument('--bind', default='0.0.0.0')
    args = p.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.bind, args.port))
    srv.listen(16)

    print("BB SOCKS5 Proxy on %s:%d" % (args.bind, args.port))
    print("Route: BB → WiFi → this host → Tailscale/Internet")

    try:
        while True:
            client, addr = srv.accept()
            t = threading.Thread(target=handle_client, args=(client,),
                                 daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\nStopped")
    finally:
        srv.close()


if __name__ == '__main__':
    main()
