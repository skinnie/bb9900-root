#!/usr/bin/env python3
"""BB 9900 HTTPS Proxy — HTTP forward proxy with modern TLS for old devices.

The BB 9900's expired root CAs prevent HTTPS to modern sites. This proxy
runs on a machine the BB can reach over WiFi and handles TLS on its behalf.

For HTTP requests: proxy passes them directly.
For HTTPS CONNECT: proxy tunnels raw TCP (BB still does its own TLS — won't
help with expired certs). Instead, use the REWRITE mode.

REWRITE mode (--rewrite): The BB requests http:// URLs and this proxy
silently upgrades them to https://, fetches with modern TLS, and returns
the content over plain HTTP. Configure the BB's WiFi proxy to this host.

Usage:
    python3 bb_https_proxy.py [--port 8080] [--rewrite] [--bind 0.0.0.0]

On the BB 9900: Options > Wi-Fi > select network > Edit >
    HTTP Proxy: <this machine's IP>
    Port: 8080
"""

import argparse
import http.server
import http.client
import socket
import ssl
import sys
import threading
import urllib.parse
import io

class ProxyHandler(http.server.BaseHTTPRequestHandler):
    rewrite_https = False
    server_version = "BBProxy/1.0"

    def do_CONNECT(self):
        host, _, port = self.path.partition(':')
        port = int(port) if port else 443
        try:
            remote = socket.create_connection((host, port), timeout=10)
        except Exception as e:
            self.send_error(502, str(e))
            return

        self.send_response(200, 'Connection established')
        self.end_headers()

        self.connection.setblocking(False)
        remote.setblocking(False)

        conns = [self.connection, remote]
        while True:
            import select
            readable, _, _ = select.select(conns, [], conns, 30)
            if not readable:
                break
            dead = False
            for s in readable:
                other = remote if s is self.connection else self.connection
                try:
                    data = s.recv(65536)
                    if not data:
                        dead = True; break
                    other.sendall(data)
                except (BlockingIOError, ssl.SSLWantReadError):
                    pass
                except Exception:
                    dead = True; break
            if dead:
                break
        remote.close()

    def do_GET(self):
        self._proxy_request('GET')

    def do_POST(self):
        self._proxy_request('POST')

    def do_PUT(self):
        self._proxy_request('PUT')

    def do_DELETE(self):
        self._proxy_request('DELETE')

    def do_HEAD(self):
        self._proxy_request('HEAD')

    def _proxy_request(self, method):
        url = self.path

        if not url.startswith('http'):
            self.send_error(400, 'Not a proxy request')
            return

        parsed = urllib.parse.urlparse(url)
        scheme = parsed.scheme
        host = parsed.hostname
        port = parsed.port

        if self.rewrite_https and scheme == 'http':
            scheme = 'https'
            if port == 80 or port is None:
                port = 443

        if port is None:
            port = 443 if scheme == 'https' else 80

        path = parsed.path or '/'
        if parsed.query:
            path += '?' + parsed.query

        body = None
        content_length = self.headers.get('Content-Length')
        if content_length:
            body = self.rfile.read(int(content_length))

        try:
            if scheme == 'https':
                ctx = ssl.create_default_context()
                conn = http.client.HTTPSConnection(host, port,
                    context=ctx, timeout=15)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=15)

            headers = {}
            for key in self.headers:
                if key.lower() in ('host', 'proxy-connection',
                                   'proxy-authorization'):
                    continue
                val = self.headers[key]
                headers[key] = val
            headers['Host'] = host
            headers['Connection'] = 'close'

            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()

            self.send_response(resp.status)
            for key, val in resp.getheaders():
                if key.lower() in ('transfer-encoding',):
                    continue
                self.send_header(key, val)
            self.end_headers()

            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                self.wfile.write(chunk)

            conn.close()

        except ssl.SSLCertVerificationError as e:
            self.send_error(502, 'TLS cert error: ' + str(e))
        except Exception as e:
            self.send_error(502, str(e))

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (self.client_address[0],
                                         fmt % args))


class ThreadedServer(http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def process_request(self, request, client_address):
        t = threading.Thread(target=self.process_request_thread,
                             args=(request, client_address))
        t.daemon = True
        t.start()

    def process_request_thread(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            pass
        try:
            self.shutdown_request(request)
        except Exception:
            pass


def main():
    p = argparse.ArgumentParser(description='BB 9900 HTTPS Proxy')
    p.add_argument('--port', type=int, default=8080)
    p.add_argument('--bind', default='0.0.0.0')
    p.add_argument('--rewrite', action='store_true',
        help='Upgrade HTTP requests to HTTPS (BB sends http://, proxy fetches https://)')
    args = p.parse_args()

    ProxyHandler.rewrite_https = args.rewrite

    server = ThreadedServer((args.bind, args.port), ProxyHandler)
    mode = "REWRITE (http→https)" if args.rewrite else "PASSTHROUGH"
    print("BB HTTPS Proxy listening on %s:%d [%s]" % (
        args.bind, args.port, mode))
    print("Configure BB WiFi proxy: %s:%d" % (
        socket.gethostname(), args.port))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped")
        server.server_close()


if __name__ == '__main__':
    main()
