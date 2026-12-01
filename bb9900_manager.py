#!/usr/bin/env python3
"""BB 9900 Revival Manager — GTK3 GUI for all BB 9900 revival tools.

One-stop shop for deploying apps, pushing certs, running proxies,
and the flash-patch "everything just works" approach.
"""

import gi
gi.require_version('Gtk', '3.0')
from gi.repository import Gtk, GLib, Pango, GdkPixbuf

import os
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
BJAVA = os.path.expanduser('~/bin/bjavaloader')


class BB9900Manager(Gtk.Window):
    def __init__(self):
        super().__init__(title="BB 9900 Revival Manager")
        self.set_default_size(650, 600)
        self.set_border_width(8)

        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        self.add(vbox)

        # ── Header ──
        header = Gtk.Label()
        header.set_markup("<big><b>BB 9900 Revival Manager</b></big>")
        header.set_xalign(0)
        vbox.pack_start(header, False, False, 4)

        # ── Device status ──
        dev_box = Gtk.Box(spacing=8)
        self.dev_label = Gtk.Label(label="Device: checking...")
        self.dev_label.set_xalign(0)
        dev_box.pack_start(self.dev_label, True, True, 0)
        refresh_btn = Gtk.Button(label="Refresh")
        refresh_btn.connect("clicked", lambda b: self.check_device())
        dev_box.pack_end(refresh_btn, False, False, 0)
        vbox.pack_start(dev_box, False, False, 0)

        sep = Gtk.Separator()
        vbox.pack_start(sep, False, False, 4)

        # ── Notebook tabs ──
        nb = Gtk.Notebook()
        vbox.pack_start(nb, True, True, 0)

        # Tab 1: Deploy Apps
        nb.append_page(self._build_deploy_tab(), Gtk.Label(label="Deploy Apps"))

        # Tab 2: Flash Patch
        nb.append_page(self._build_flash_tab(), Gtk.Label(label="Flash Patch"))

        # Tab 3: Proxies
        nb.append_page(self._build_proxy_tab(), Gtk.Label(label="Proxies"))

        # ── Log ──
        log_frame = Gtk.Frame(label=" Log ")
        sw = Gtk.ScrolledWindow()
        sw.set_min_content_height(120)
        sw.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        self.log_view = Gtk.TextView()
        self.log_view.set_editable(False)
        self.log_view.set_cursor_visible(False)
        self.log_view.override_font(Pango.FontDescription("monospace 9"))
        self.log_buf = self.log_view.get_buffer()
        sw.add(self.log_view)
        log_frame.add(sw)
        vbox.pack_start(log_frame, False, False, 0)

        self.connect("destroy", Gtk.main_quit)
        self.check_device()

    def log(self, msg):
        ts = time.strftime("%H:%M:%S")
        line = "[%s] %s\n" % (ts, msg)
        GLib.idle_add(self._append_log, line)

    def _append_log(self, line):
        end = self.log_buf.get_end_iter()
        self.log_buf.insert(end, line)
        end = self.log_buf.get_end_iter()
        self.log_view.scroll_to_iter(end, 0, False, 0, 0)
        if self.log_buf.get_line_count() > 300:
            start = self.log_buf.get_start_iter()
            trim = self.log_buf.get_iter_at_line(self.log_buf.get_line_count() - 300)
            self.log_buf.delete(start, trim)

    def check_device(self):
        def _check():
            r = subprocess.run(['lsusb'], capture_output=True, text=True)
            if '0fca' in r.stdout:
                GLib.idle_add(self.dev_label.set_markup,
                    "Device: <b>BB 9900 connected</b> (normal mode)")
            elif '05c6:9008' in r.stdout.lower():
                GLib.idle_add(self.dev_label.set_markup,
                    "Device: <b>BB 9900 download mode</b> (ready for flash)")
            else:
                GLib.idle_add(self.dev_label.set_text, "Device: not found")
        threading.Thread(target=_check, daemon=True).start()

    # ── Deploy Tab ──

    def _build_deploy_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_border_width(8)

        apps = [
            ("certfix.cod", "CertFix — Root CA installer",
             "Installs modern root CAs from SD card into DeviceKeyStore"),
            ("gpsfix.cod", "GpsFix — Autonomous GPS + satellite viewer",
             "Forces GPS_MODE_AUTONOMOUS, shows satellite SNR/count"),
            ("bbotp.cod", "bbOTP — TOTP 2FA codes",
             "Ente Auth replacement with TOTP vault (from ../bbotp/out/bb/)"),
            ("BBSSH.cod", "BBSSH — SSH client",
             "SSH into NAS / Tailscale nodes"),
        ]

        self.app_checks = {}
        for fname, title, desc in apps:
            if fname == "bbotp.cod":
                path = os.path.join(HERE, '..', 'bbotp', 'out', 'bb', fname)
            else:
                path = os.path.join(HERE, fname)
            exists = os.path.exists(path)

            row = Gtk.Box(spacing=8)
            cb = Gtk.CheckButton()
            cb.set_active(exists)
            cb.set_sensitive(exists)
            row.pack_start(cb, False, False, 0)
            self.app_checks[fname] = (cb, path)

            lbl = Gtk.Label()
            status = "" if exists else " <i>(not found)</i>"
            lbl.set_markup("<b>%s</b>%s\n<small>%s</small>" % (title, status, desc))
            lbl.set_xalign(0)
            lbl.set_line_wrap(True)
            row.pack_start(lbl, True, True, 0)

            box.pack_start(row, False, False, 2)

        sep = Gtk.Separator()
        box.pack_start(sep, False, False, 4)

        # Push certs checkbox
        self.push_certs_check = Gtk.CheckButton(label="Push 23 modern root CA certs to SD card first")
        self.push_certs_check.set_active(True)
        box.pack_start(self.push_certs_check, False, False, 0)

        # Deploy button
        btn_box = Gtk.Box(spacing=8)
        self.deploy_btn = Gtk.Button(label="Deploy Selected")
        self.deploy_btn.get_style_context().add_class("suggested-action")
        self.deploy_btn.connect("clicked", self.on_deploy)
        btn_box.pack_end(self.deploy_btn, False, False, 0)
        box.pack_start(btn_box, False, False, 4)

        return box

    def on_deploy(self, btn):
        self.deploy_btn.set_sensitive(False)

        def _run():
            try:
                if self.push_certs_check.get_active():
                    self.log("Pushing certs to SD card...")
                    r = subprocess.run(
                        [sys.executable, '-Iu',
                         os.path.join(HERE, 'bb9900_push_certs.py')],
                        capture_output=True, text=True, timeout=60)
                    self.log(r.stdout.strip().split('\n')[-1] if r.stdout else "cert push done")

                for fname, (cb, path) in self.app_checks.items():
                    if not cb.get_active():
                        continue
                    self.log("USB reset...")
                    subprocess.run([sys.executable, '-Ic',
                        "import usb.core; d=usb.core.find(idVendor=0x0fca); d and d.reset()"],
                        timeout=5, capture_output=True)
                    time.sleep(5)

                    self.log("Loading %s..." % fname)
                    r = subprocess.run(
                        [BJAVA, 'load', path],
                        capture_output=True, text=True, timeout=120)
                    if r.returncode == 0:
                        self.log("  %s loaded OK" % fname)
                    else:
                        self.log("  %s FAILED: %s" % (fname, r.stderr.strip()))

                self.log("Deploy complete")
            except Exception as e:
                self.log("Deploy error: %s" % e)
            finally:
                GLib.idle_add(self.deploy_btn.set_sensitive, True)
                GLib.idle_add(self.check_device)

        threading.Thread(target=_run, daemon=True).start()

    # ── Flash Patch Tab ──

    def _build_flash_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_border_width(8)

        warn = Gtk.Label()
        warn.set_markup(
            "<b>Flash-Level Code Signing Bypass</b>\n\n"
            "This patches Ce_CodeSigning_verify in NAND flash to always return 1,\n"
            "allowing modified .cod files (like patched root CAs) to load.\n\n"
            "<b>Steps:</b>\n"
            "1. Put device in download mode (power off, hold both vol + power)\n"
            "2. Click 'Patch Code Signing' (needs sudo)\n"
            "3. Device reboots with patched code signing\n"
            "4. Click 'Load Patched Certs' to install modern root CAs in TrustedKeyStore\n\n"
            "<i>This gives TRUE system-wide HTTPS with modern root CAs!</i>"
        )
        warn.set_xalign(0)
        warn.set_line_wrap(True)
        box.pack_start(warn, False, False, 4)

        sep = Gtk.Separator()
        box.pack_start(sep, False, False, 4)

        patched = os.path.join(HERE, 'cert_dump', 'modules', 'net_rim_crypto_patched.cod')
        if os.path.exists(patched):
            lbl = Gtk.Label()
            lbl.set_markup("Patched cert module: <b>ready</b> (%d bytes)" % os.path.getsize(patched))
            lbl.set_xalign(0)
            box.pack_start(lbl, False, False, 0)
        else:
            lbl = Gtk.Label()
            lbl.set_markup("Patched cert module: <span color='red'>not found</span> — run bb9900_patch_certs.py first")
            lbl.set_xalign(0)
            box.pack_start(lbl, False, False, 0)

        btn_box = Gtk.Box(spacing=8)

        self.patch_btn = Gtk.Button(label="Step 1: Patch Code Signing")
        self.patch_btn.connect("clicked", self.on_flash_patch)
        btn_box.pack_start(self.patch_btn, True, True, 0)

        self.load_certs_btn = Gtk.Button(label="Step 2: Load Patched Certs")
        self.load_certs_btn.connect("clicked", self.on_load_patched_certs)
        btn_box.pack_start(self.load_certs_btn, True, True, 0)

        box.pack_start(btn_box, False, False, 4)

        btn_box2 = Gtk.Box(spacing=8)
        status_btn = Gtk.Button(label="Check Status")
        status_btn.connect("clicked", self.on_flash_status)
        btn_box2.pack_start(status_btn, False, False, 0)

        unpatch_btn = Gtk.Button(label="Undo Patch")
        unpatch_btn.get_style_context().add_class("destructive-action")
        unpatch_btn.connect("clicked", self.on_flash_unpatch)
        btn_box2.pack_end(unpatch_btn, False, False, 0)
        box.pack_start(btn_box2, False, False, 0)

        return box

    def _run_flash_cmd(self, subcmd):
        def _run():
            self.log("Running: flash_patch_certs.py %s" % subcmd)
            r = subprocess.run(
                [sys.executable, os.path.join(HERE, 'flash_patch_certs.py'), subcmd],
                capture_output=True, text=True, timeout=300)
            for line in (r.stdout or '').strip().split('\n'):
                if line.strip():
                    self.log("  " + line)
            if r.stderr and r.returncode != 0:
                self.log("  ERROR: " + r.stderr.strip()[:200])
            GLib.idle_add(self.check_device)
        threading.Thread(target=_run, daemon=True).start()

    def on_flash_patch(self, btn):
        self._run_flash_cmd('patch')

    def on_load_patched_certs(self, btn):
        self._run_flash_cmd('load')

    def on_flash_status(self, btn):
        self._run_flash_cmd('status')

    def on_flash_unpatch(self, btn):
        self._run_flash_cmd('unpatch')

    # ── Proxy Tab ──

    def _build_proxy_tab(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        box.set_border_width(8)

        lbl = Gtk.Label()
        lbl.set_markup(
            "For a full proxy GUI with logging, run:\n"
            "<b>python3 bb_proxy_manager.py</b>\n\n"
            "Quick-start buttons below launch proxies in the background."
        )
        lbl.set_xalign(0)
        lbl.set_line_wrap(True)
        box.pack_start(lbl, False, False, 4)

        self.http_pid = None
        self.socks_pid = None

        btn_box = Gtk.Box(spacing=8)
        self.http_proxy_btn = Gtk.Button(label="Start HTTP Proxy (:8080)")
        self.http_proxy_btn.connect("clicked", self.on_http_proxy)
        btn_box.pack_start(self.http_proxy_btn, True, True, 0)

        self.socks_proxy_btn = Gtk.Button(label="Start SOCKS5 Proxy (:1080)")
        self.socks_proxy_btn.connect("clicked", self.on_socks_proxy)
        btn_box.pack_start(self.socks_proxy_btn, True, True, 0)
        box.pack_start(btn_box, False, False, 4)

        return box

    def on_http_proxy(self, btn):
        if self.http_pid is None:
            proc = subprocess.Popen(
                [sys.executable, os.path.join(HERE, 'bb_https_proxy.py'),
                 '--rewrite', '--port', '8080'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.http_pid = proc.pid
            self.http_proxy_btn.set_label("Stop HTTP Proxy (PID %d)" % proc.pid)
            self.log("HTTP proxy started, PID %d" % proc.pid)
        else:
            try:
                os.kill(self.http_pid, 15)
            except Exception:
                pass
            self.log("HTTP proxy stopped (PID %d)" % self.http_pid)
            self.http_pid = None
            self.http_proxy_btn.set_label("Start HTTP Proxy (:8080)")

    def on_socks_proxy(self, btn):
        if self.socks_pid is None:
            proc = subprocess.Popen(
                [sys.executable, os.path.join(HERE, 'bb_socks_proxy.py'),
                 '--port', '1080'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.socks_pid = proc.pid
            self.socks_proxy_btn.set_label("Stop SOCKS5 Proxy (PID %d)" % proc.pid)
            self.log("SOCKS5 proxy started, PID %d" % proc.pid)
        else:
            try:
                os.kill(self.socks_pid, 15)
            except Exception:
                pass
            self.log("SOCKS5 proxy stopped (PID %d)" % self.socks_pid)
            self.socks_pid = None
            self.socks_proxy_btn.set_label("Start SOCKS5 Proxy (:1080)")


def main():
    win = BB9900Manager()
    win.show_all()
    Gtk.main()


if __name__ == '__main__':
    main()
