#!/usr/bin/env python3
"""Simple desktop GUI for the BB 9900 TLS 1.2 /reentry kit."""

import getpass
import os
import socket
import subprocess
import time
import tkinter as tk
from pathlib import Path
from tkinter import ttk

HERE = Path(__file__).resolve().parent
LOGS = HERE / "logs"
PIDFILE = LOGS / "kit.pid"
BEACONS = HERE / "web" / "beacons.log"
SERVED = HERE / "web" / "served.log"
BOLD = ("DejaVu Sans", 11, "bold")
NORMAL = ("DejaVu Sans", 10)
SMALL = ("DejaVu Sans", 9)
URL_FONT = ("DejaVu Sans Mono", 12, "bold")
BIG = ("DejaVu Sans", 16, "bold")


def detect_ip() -> str:
    """Read the PC's LAN/Wi-Fi IP automatically (no hardcoded address)."""
    ip = ""
    # Best method: what source address the OS would use to reach the internet.
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
    except Exception:
        pass
    if not ip or ip.startswith("127."):
        try:
            ip = socket.gethostbyname(socket.gethostname())
        except Exception:
            ip = ""
    if not ip:
        ip = "127.0.0.1"
    return ip


def pid_alive() -> tuple[bool, str]:
    if not PIDFILE.exists():
        return False, ""
    try:
        pid = PIDFILE.read_text().strip()
        if not pid:
            return False, ""
        os.kill(int(pid), 0)
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace")
        if "start.sh" in cmdline:
            return True, pid
    except Exception:
        pass
    return False, ""


def tail_line(path: Path) -> str:
    try:
        data = path.read_text(errors="replace").splitlines()
        for line in reversed(data[-40:]):
            if line.strip():
                return line.strip()
    except Exception:
        pass
    return ""


class ReentryGui:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        root.title("BB 9900 TLS 1.2 Reentry Kit")
        root.geometry("860x680")
        root.minsize(780, 620)
        root.configure(bg="#f5f6f8")

        self.ip_var = tk.StringVar(value=detect_ip())
        self.status_var = tk.StringVar(value="")
        self.status_detail = tk.StringVar(value="")
        self.activity_var = tk.StringVar(value="No phone activity yet.")
        self.save_status_var = tk.StringVar(value="Save the two links as REENTRY_LINKS.txt on the phone (SD card or internal memory).")
        self.first_url_var = tk.StringVar()
        self.bookmark_url_var = tk.StringVar()

        self._build_ui()
        self.update_urls()
        self.refresh_status()
        self.root.after(1000, self.poll)

    def _build_ui(self) -> None:
        outer = ttk.Frame(self.root, padding=16)
        outer.pack(fill="both", expand=True)

        title = tk.Label(outer, text="BB 9900 — TLS 1.2 Reentry", font=BIG, bg="#f5f6f8", fg="#111827")
        title.pack(anchor="w")
        sub = tk.Label(outer, text="PC helper: starts the local server and gives the phone its exact links.",
                       font=NORMAL, bg="#f5f6f8", fg="#4b5563")
        sub.pack(anchor="w", pady=(2, 12))

        # Status card
        card = tk.Frame(outer, bg="white", highlightbackground="#d1d5db", highlightthickness=1, bd=0)
        card.pack(fill="x", pady=(0, 12))
        status_row = tk.Frame(card, bg="white")
        status_row.pack(fill="x", padx=12, pady=10)
        self.status_dot = tk.Label(status_row, text="●", font=("DejaVu Sans", 18, "bold"), bg="white", fg="#9ca3af")
        self.status_dot.pack(side="left")
        self.status_label = tk.Label(status_row, textvariable=self.status_var, font=BOLD, bg="white", fg="#111827")
        self.status_label.pack(side="left", padx=(6, 0))
        self.detail_label = tk.Label(status_row, textvariable=self.status_detail, font=SMALL, bg="white", fg="#6b7280")
        self.detail_label.pack(side="left", padx=(12, 0))
        btns = tk.Frame(status_row, bg="white")
        btns.pack(side="right")
        self.start_btn = ttk.Button(btns, text="Start server", command=self.start_server)
        self.start_btn.pack(side="left", padx=3)
        self.stop_btn = ttk.Button(btns, text="Stop server", command=self.stop_server)
        self.stop_btn.pack(side="left", padx=3)

        # IP card
        ipcard = tk.Frame(outer, bg="white", highlightbackground="#d1d5db", highlightthickness=1)
        ipcard.pack(fill="x", pady=(0, 12))
        iprow = tk.Frame(ipcard, bg="white")
        iprow.pack(fill="x", padx=12, pady=10)
        tk.Label(iprow, text="This PC's Wi-Fi IP:", font=BOLD, bg="white", fg="#111827").pack(side="left")
        self.ip_label = tk.Label(iprow, textvariable=self.ip_var, font=("DejaVu Sans Mono", 13, "bold"),
                                 bg="white", fg="#1d4ed8")
        self.ip_label.pack(side="left", padx=(8, 8))
        ttk.Button(iprow, text="Refresh IP", command=self.refresh_ip).pack(side="left")
        tk.Label(iprow, text="(read automatically from this computer)", font=SMALL,
                 bg="white", fg="#6b7280").pack(side="left", padx=(10, 0))

        # URLs card
        urlcard = tk.Frame(outer, bg="white", highlightbackground="#d1d5db", highlightthickness=1)
        urlcard.pack(fill="x", pady=(0, 12))
        self._url_row(urlcard, "First time / restart a run:",
                      "Open this in the phone Browser once after the server starts (or if a run gets stuck).",
                      self.first_url_var, first=True)
        ttk.Separator(urlcard, orient="horizontal").pack(fill="x", padx=12)
        self._url_row(urlcard, "Bookmark this (everyday use):",
                      "Save this as a Browser bookmark. After any phone reboot: open Browser, tap this bookmark.",
                      self.bookmark_url_var, first=False)
        ttk.Separator(urlcard, orient="horizontal").pack(fill="x", padx=12)
        save_row = tk.Frame(urlcard, bg="white")
        save_row.pack(fill="x", padx=12, pady=(8, 10))
        ttk.Button(save_row, text="Save links to phone (.txt)", command=self.save_links_to_phone).pack(side="left")
        tk.Label(save_row, textvariable=self.save_status_var, font=SMALL, bg="white", fg="#4b5563",
                 anchor="w", justify="left", wraplength=610).pack(side="left", padx=(10, 0), fill="x", expand=True)

        # Instructions card
        inscard = tk.Frame(outer, bg="white", highlightbackground="#d1d5db", highlightthickness=1)
        inscard.pack(fill="both", expand=True, pady=(0, 10))
        tk.Label(inscard, text="Simple steps", font=BOLD, bg="white", fg="#111827",
                 anchor="w").pack(fill="x", padx=12, pady=(10, 4))
        steps = (
            "1.  Make sure the phone's Wi-Fi is ON and connected to the same Wi-Fi as this computer.\n"
            "2.  On the phone, open the BlackBerry Browser.\n"
            "3.  FIRST TIME ONLY: type the FIRST-TIME link above (or copy it from the first box).\n"
            "4.  The page runs several stages and reloads itself. It may close the tab; if it does, reopen the BOOKMARK link.\n"
            "5.  Keep the phone screen awake. The whole run usually takes 10–60 seconds.\n"
            "6.  When the verify page says GOOGLE_OK / GITHUB_OK / EXAMPLE_OK / WIKI_OK, it is done.\n"
            "7.  Bookmark the BOOKMARK link once. After any future phone reboot, just open Browser and tap that bookmark."
        )
        tk.Label(inscard, text=steps, font=NORMAL, bg="white", fg="#1f2937", justify="left",
                 anchor="nw", wraplength=790).pack(fill="x", padx=12, pady=(0, 8))

        # Activity line
        act = tk.Frame(outer, bg="#eef2ff", highlightbackground="#c7d2fe", highlightthickness=1)
        act.pack(fill="x")
        tk.Label(act, text="Phone activity:", font=BOLD, bg="#eef2ff", fg="#3730a3").pack(side="left", padx=(10, 6), pady=7)
        tk.Label(act, textvariable=self.activity_var, font=SMALL, bg="#eef2ff", fg="#3730a3",
                 anchor="w").pack(side="left", fill="x", expand=True, padx=(0, 10), pady=7)

    def _url_row(self, parent: tk.Frame, title: str, hint: str, var: tk.StringVar, first: bool) -> None:
        row = tk.Frame(parent, bg="white")
        row.pack(fill="x", padx=12, pady=10)
        tk.Label(row, text=title, font=BOLD, bg="white", fg="#111827").pack(anchor="w")
        tk.Label(row, text=hint, font=SMALL, bg="white", fg="#6b7280").pack(anchor="w", pady=(1, 4))
        e = tk.Entry(row, textvariable=var, font=URL_FONT, fg="#111827", bg="#f9fafb",
                     relief="solid", bd=1, readonlybackground="#f9fafb")
        e.configure(state="readonly")
        e.pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Copy", command=lambda v=var: self.copy_to_clipboard(v.get())).pack(side="left", padx=(8, 0))

    def copy_to_clipboard(self, text: str) -> None:
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.root.update_idletasks()
            self.activity_var.set("Copied to clipboard: " + text)
        except Exception:
            pass

    def refresh_ip(self) -> None:
        self.ip_var.set(detect_ip())
        self.update_urls()

    def update_urls(self) -> None:
        ip = self.ip_var.get().strip() or detect_ip()
        self.first_url_var.set(f"http://{ip}:8080/reentry?force=1")
        self.bookmark_url_var.set(f"http://{ip}:8080/reentry")

    def _phone_storage_targets(self) -> list[Path]:
        """Find mounted BlackBerry storage (internal memory and/or SD card)."""
        user = getpass.getuser() if hasattr(getpass, "getuser") else os.environ.get("USER", "")
        bases = [Path("/media") / user, Path("/run/media") / user, Path("/media")]
        roots: list[Path] = []
        seen = set()
        for base in bases:
            try:
                if not base.is_dir():
                    continue
                for p in base.iterdir():
                    if not p.is_dir():
                        continue
                    nm = p.name.lower()
                    if "blackberry" not in nm:
                        continue
                    try:
                        if not os.access(p, os.W_OK):
                            continue
                    except Exception:
                        continue
                    if p not in seen:
                        seen.add(p)
                        roots.append(p)
            except Exception:
                pass
        targets: list[Path] = []
        for r in sorted(roots):
            bb = r / "BlackBerry"
            targets.append(bb if bb.is_dir() else r)
        return targets

    def save_links_to_phone(self) -> None:
        self.update_urls()
        ip = self.ip_var.get().strip()
        content = (
            "BB 9900 TLS 1.2 REENTRY LINKS\r\n"
            "PC IP: " + ip + "\r\n\r\n"
            "1) FIRST TIME (type/open this in the BlackBerry Browser):\r\n"
            + self.first_url_var.get() + "\r\n\r\n"
            "2) BOOKMARK (save in Browser bookmarks; use after any reboot):\r\n"
            + self.bookmark_url_var.get() + "\r\n\r\n"
            "How to use:\r\n"
            "1. Phone and PC must be on the same Wi-Fi.\r\n"
            "2. Open the BlackBerry Browser; go to the FIRST TIME link.\r\n"
            "3. If the page closes or reloads, open the BOOKMARK link again.\r\n"
            "4. Wait for the verify page to show GOOGLE_OK / GITHUB_OK / EXAMPLE_OK / WIKI_OK.\r\n"
            "5. Bookmark the BOOKMARK link once; after future reboots just open Browser and tap it.\r\n"
        )
        targets = self._phone_storage_targets()
        if not targets:
            self.save_status_var.set(
                "No mounted BlackBerry storage found. Connect the phone by USB, enable Media Sync/USB mass storage, "
                "then click again (expect BLACKBERRY1 / BLACKBERRY2 under /media)."
            )
            return
        written: list[str] = []
        errors: list[str] = []
        for d in targets:
            try:
                path = d / "REENTRY_LINKS.txt"
                with open(path, "w", encoding="ascii", newline="") as f:
                    f.write(content)
                written.append(str(path))
            except Exception as e:
                errors.append(f"{d}: {e}")
        if written:
            msg = "Saved: " + "; ".join(written)
            if errors:
                msg += " (failed: " + "; ".join(errors) + ")"
            self.save_status_var.set(msg)
            self.activity_var.set(msg)
        else:
            self.save_status_var.set("Could not write to phone storage: " + "; ".join(errors))

    def update_activity(self) -> None:
        line = tail_line(BEACONS)
        if line:
            # trim timestamp and decode common URL encoding lightly
            try:
                from urllib.parse import unquote
                line = unquote(line)
            except Exception:
                pass
            if len(line) > 120:
                line = line[:117] + "..."
            self.activity_var.set(line)
        elif tail_line(SERVED):
            self.activity_var.set("Server has seen requests (see logs).")
        else:
            self.activity_var.set("No phone activity yet. Waiting for the phone Browser.")

    def refresh_status(self) -> None:
        alive, pid = pid_alive()
        if alive:
            self.status_dot.configure(fg="#16a34a")
            self.status_var.set("Server running")
            self.status_label.configure(fg="#166534")
            self.status_detail.set(f"pid {pid} — listening on port 8080")
        else:
            self.status_dot.configure(fg="#dc2626")
            self.status_var.set("Server stopped")
            self.status_label.configure(fg="#991b1b")
            self.status_detail.set("click Start server")
        self.update_activity()

    def poll(self) -> None:
        self.refresh_status()
        self.root.after(1000, self.poll)

    def start_server(self) -> None:
        alive, _ = pid_alive()
        if alive:
            self.refresh_status()
            return
        LOGS.mkdir(parents=True, exist_ok=True)
        try:
            subprocess.Popen(
                ["/bin/bash", str(HERE / "autostart.sh")],
                cwd=str(HERE),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            self.activity_var.set("Starting server...")
            self.root.after(900, self.refresh_status)
        except Exception as e:
            self.activity_var.set("Start failed: " + str(e))

    def stop_server(self) -> None:
        try:
            subprocess.run(["/bin/bash", str(HERE / "stop.sh")], cwd=str(HERE),
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        except Exception:
            pass
        self.root.after(300, self.refresh_status)


def main() -> None:
    root = tk.Tk()
    ReentryGui(root)
    root.mainloop()


if __name__ == "__main__":
    main()
