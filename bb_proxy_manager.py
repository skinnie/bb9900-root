#!/usr/bin/env python3
"""BB 9900 Proxy Manager — GTK3 GUI for HTTP + SOCKS5 proxies.

Runs on the NAS or X230. Provides the BB 9900 with:
  - HTTP proxy with REWRITE mode (http→https) for HTTPS on old devices
  - SOCKS5 proxy for Tailscale / NAS connectivity

Usage:
    python3 bb_proxy_manager.py
"""

import gi
gi.require_version('Gtk', '3.0')
from gi.repository import Gtk, GLib, Pango

import http.server
import http.client
import select
import socket
import ssl
import struct
import sys
import threading
import urllib.parse
import time


# ── HTTP Proxy (from bb_https_proxy.py) ─────────────────────────

class ProxyHandler(http.server.BaseHTTPRequestHandler):
    rewrite_https = True
    server_version = "BBProxy/1.0"
    log_callback = None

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

    def do_GET(self): self._proxy_request('GET')
    def do_POST(self): self._proxy_request('POST')
    def do_PUT(self): self._proxy_request('PUT')
    def do_DELETE(self): self._proxy_request('DELETE')
    def do_HEAD(self): self._proxy_request('HEAD')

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
        cl = self.headers.get('Content-Length')
        if cl:
            body = self.rfile.read(int(cl))
        try:
            if scheme == 'https':
                ctx = ssl.create_default_context()
                conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=15)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=15)
            headers = {}
            for key in self.headers:
                if key.lower() in ('host', 'proxy-connection', 'proxy-authorization'):
                    continue
                headers[key] = self.headers[key]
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
        msg = fmt % args
        if self.log_callback:
            self.log_callback("HTTP", self.client_address[0], msg)


class ThreadedHTTPServer(http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    def process_request(self, request, client_address):
        t = threading.Thread(target=self._handle, args=(request, client_address), daemon=True)
        t.start()
    def _handle(self, request, client_address):
        try:
            self.finish_request(request, client_address)
        except Exception:
            pass
        try:
            self.shutdown_request(request)
        except Exception:
            pass


# ── SOCKS5 Proxy (from bb_socks_proxy.py) ───────────────────────

class Socks5Server:
    def __init__(self, bind, port, log_callback=None):
        self.bind = bind
        self.port = port
        self.log_callback = log_callback
        self.srv = None
        self.running = False

    def start(self):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.settimeout(1)
        self.srv.bind((self.bind, self.port))
        self.srv.listen(16)
        self.running = True
        while self.running:
            try:
                client, addr = self.srv.accept()
                t = threading.Thread(target=self._handle_client, args=(client, addr), daemon=True)
                t.start()
            except socket.timeout:
                continue
            except OSError:
                break
        try:
            self.srv.close()
        except Exception:
            pass

    def stop(self):
        self.running = False
        try:
            self.srv.close()
        except Exception:
            pass

    def _handle_client(self, client, addr):
        try:
            self._handle(client, addr)
        except Exception as e:
            if self.log_callback:
                self.log_callback("SOCKS", addr[0], "Error: %s" % e)
        finally:
            client.close()

    def _handle(self, client, addr):
        ver, nmethods = struct.unpack('!BB', self._recv(client, 2))
        if ver != 5:
            return
        self._recv(client, nmethods)
        client.sendall(struct.pack('!BB', 5, 0))
        ver, cmd, _, atyp = struct.unpack('!BBBB', self._recv(client, 4))
        if ver != 5 or cmd != 1:
            client.sendall(struct.pack('!BBBBIH', 5, 7, 0, 1, 0, 0))
            return
        if atyp == 1:
            dest = socket.inet_ntoa(self._recv(client, 4))
        elif atyp == 3:
            alen = struct.unpack('!B', self._recv(client, 1))[0]
            dest = self._recv(client, alen).decode('ascii')
        elif atyp == 4:
            dest = socket.inet_ntop(socket.AF_INET6, self._recv(client, 16))
        else:
            client.sendall(struct.pack('!BBBBIH', 5, 8, 0, 1, 0, 0))
            return
        port = struct.unpack('!H', self._recv(client, 2))[0]
        try:
            remote = socket.create_connection((dest, port), timeout=10)
        except Exception as e:
            if self.log_callback:
                self.log_callback("SOCKS", addr[0], "FAIL %s:%d %s" % (dest, port, e))
            client.sendall(struct.pack('!BBBBIH', 5, 5, 0, 1, 0, 0))
            return
        client.sendall(struct.pack('!BBBBIH', 5, 0, 0, 1, 0, 0))
        if self.log_callback:
            self.log_callback("SOCKS", addr[0], "→ %s:%d" % (dest, port))
        self._relay(client, remote)
        remote.close()

    def _recv(self, sock, n):
        buf = b''
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("short read")
            buf += chunk
        return buf

    def _relay(self, a, b):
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


# ── GTK3 GUI ────────────────────────────────────────────────────

class ProxyManagerWindow(Gtk.Window):
    def __init__(self):
        super().__init__(title="BB 9900 Proxy Manager")
        self.set_default_size(600, 500)
        self.set_border_width(8)

        self.http_server = None
        self.http_thread = None
        self.socks_server = None
        self.socks_thread = None
        self.http_count = 0
        self.socks_count = 0

        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.add(vbox)

        # ── Info bar ──
        info = Gtk.Label()
        info.set_markup(
            "<b>BB 9900 Proxy Manager</b>\n"
            "Run these proxies on a machine the BB can reach over WiFi.\n"
            "Configure the BB's WiFi HTTP proxy to this host's IP."
        )
        info.set_line_wrap(True)
        info.set_xalign(0)
        vbox.pack_start(info, False, False, 4)

        # ── Local IP ──
        ip = self._get_local_ip()
        ip_label = Gtk.Label()
        ip_label.set_markup("This machine: <b>%s</b>" % ip)
        ip_label.set_xalign(0)
        ip_label.set_selectable(True)
        vbox.pack_start(ip_label, False, False, 0)

        sep = Gtk.Separator()
        vbox.pack_start(sep, False, False, 4)

        # ── HTTP Proxy section ──
        http_frame = Gtk.Frame(label=" HTTP Proxy (REWRITE http→https) ")
        http_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        http_box.set_border_width(6)
        http_frame.add(http_box)

        row = Gtk.Box(spacing=8)
        row.pack_start(Gtk.Label(label="Port:"), False, False, 0)
        self.http_port = Gtk.SpinButton.new_with_range(1024, 65535, 1)
        self.http_port.set_value(8080)
        row.pack_start(self.http_port, False, False, 0)

        self.http_rewrite = Gtk.CheckButton(label="Rewrite http→https")
        self.http_rewrite.set_active(True)
        row.pack_start(self.http_rewrite, False, False, 0)

        self.http_btn = Gtk.Button(label="Start")
        self.http_btn.connect("clicked", self.on_http_toggle)
        row.pack_end(self.http_btn, False, False, 0)
        http_box.pack_start(row, False, False, 0)

        self.http_status = Gtk.Label(label="Stopped")
        self.http_status.set_xalign(0)
        http_box.pack_start(self.http_status, False, False, 0)

        vbox.pack_start(http_frame, False, False, 0)

        # ── SOCKS5 Proxy section ──
        socks_frame = Gtk.Frame(label=" SOCKS5 Proxy (Tailscale / NAS) ")
        socks_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        socks_box.set_border_width(6)
        socks_frame.add(socks_box)

        row2 = Gtk.Box(spacing=8)
        row2.pack_start(Gtk.Label(label="Port:"), False, False, 0)
        self.socks_port = Gtk.SpinButton.new_with_range(1024, 65535, 1)
        self.socks_port.set_value(1080)
        row2.pack_start(self.socks_port, False, False, 0)

        self.socks_btn = Gtk.Button(label="Start")
        self.socks_btn.connect("clicked", self.on_socks_toggle)
        row2.pack_end(self.socks_btn, False, False, 0)
        socks_box.pack_start(row2, False, False, 0)

        self.socks_status = Gtk.Label(label="Stopped")
        self.socks_status.set_xalign(0)
        socks_box.pack_start(self.socks_status, False, False, 0)

        vbox.pack_start(socks_frame, False, False, 0)

        # ── BB Setup instructions ──
        setup_frame = Gtk.Frame(label=" BB 9900 Setup ")
        setup_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        setup_box.set_border_width(6)
        setup_frame.add(setup_box)
        for line in [
            "1. Options → Wi-Fi → select your network → Edit",
            "2. HTTP Proxy: %s" % ip,
            "3. HTTP Proxy Port: 8080",
            "4. Save and reconnect to WiFi",
            "",
            "For NAS/Tailscale via SOCKS5:",
            "   BBSSH supports SOCKS — point it to %s:1080" % ip,
        ]:
            lbl = Gtk.Label(label=line)
            lbl.set_xalign(0)
            setup_box.pack_start(lbl, False, False, 0)

        vbox.pack_start(setup_frame, False, False, 0)

        # ── Log ──
        log_frame = Gtk.Frame(label=" Log ")
        sw = Gtk.ScrolledWindow()
        sw.set_min_content_height(150)
        sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        self.log_view = Gtk.TextView()
        self.log_view.set_editable(False)
        self.log_view.set_cursor_visible(False)
        self.log_view.override_font(Pango.FontDescription("monospace 9"))
        self.log_buf = self.log_view.get_buffer()
        sw.add(self.log_view)
        log_frame.add(sw)
        vbox.pack_start(log_frame, True, True, 0)

        self.connect("destroy", self.on_quit)
        self.log_msg("SYS", "", "Ready. Start proxies above.")

    def _get_local_ip(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return "127.0.0.1"

    def log_msg(self, proto, client, msg):
        ts = time.strftime("%H:%M:%S")
        line = "[%s] %s %s %s\n" % (ts, proto, client, msg)
        GLib.idle_add(self._append_log, line)

    def _append_log(self, line):
        end = self.log_buf.get_end_iter()
        self.log_buf.insert(end, line)
        # Auto-scroll
        end = self.log_buf.get_end_iter()
        self.log_view.scroll_to_iter(end, 0, False, 0, 0)
        # Trim log to 500 lines
        if self.log_buf.get_line_count() > 500:
            start = self.log_buf.get_start_iter()
            trim = self.log_buf.get_iter_at_line(self.log_buf.get_line_count() - 500)
            self.log_buf.delete(start, trim)

    def on_http_toggle(self, btn):
        if self.http_server is None:
            port = int(self.http_port.get_value())
            rewrite = self.http_rewrite.get_active()

            ProxyHandler.rewrite_https = rewrite
            ProxyHandler.log_callback = self.log_msg

            try:
                self.http_server = ThreadedHTTPServer(('0.0.0.0', port), ProxyHandler)
            except OSError as e:
                self.log_msg("HTTP", "", "FAILED: %s" % e)
                return

            self.http_thread = threading.Thread(target=self.http_server.serve_forever, daemon=True)
            self.http_thread.start()

            mode = "REWRITE" if rewrite else "PASSTHROUGH"
            self.http_status.set_text("Running on :%d [%s]" % (port, mode))
            self.http_btn.set_label("Stop")
            self.http_port.set_sensitive(False)
            self.http_rewrite.set_sensitive(False)
            self.log_msg("HTTP", "", "Started on :%d [%s]" % (port, mode))
        else:
            self.http_server.shutdown()
            self.http_server = None
            self.http_thread = None
            self.http_status.set_text("Stopped")
            self.http_btn.set_label("Start")
            self.http_port.set_sensitive(True)
            self.http_rewrite.set_sensitive(True)
            self.log_msg("HTTP", "", "Stopped")

    def on_socks_toggle(self, btn):
        if self.socks_server is None:
            port = int(self.socks_port.get_value())
            self.socks_server = Socks5Server('0.0.0.0', port, self.log_msg)
            self.socks_thread = threading.Thread(target=self.socks_server.start, daemon=True)
            self.socks_thread.start()

            self.socks_status.set_text("Running on :%d" % port)
            self.socks_btn.set_label("Stop")
            self.socks_port.set_sensitive(False)
            self.log_msg("SOCKS", "", "Started on :%d" % port)
        else:
            self.socks_server.stop()
            self.socks_server = None
            self.socks_thread = None
            self.socks_status.set_text("Stopped")
            self.socks_btn.set_label("Start")
            self.socks_port.set_sensitive(True)
            self.log_msg("SOCKS", "", "Stopped")

    def on_quit(self, *args):
        if self.http_server:
            self.http_server.shutdown()
        if self.socks_server:
            self.socks_server.stop()
        Gtk.main_quit()


def main():
    win = ProxyManagerWindow()
    win.show_all()
    Gtk.main()


if __name__ == '__main__':
    main()
