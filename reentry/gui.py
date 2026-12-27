#!/usr/bin/env python3
"""Material-inspired desktop GUI for the BB 9900 TLS 1.2 /reentry kit.

Features: auto-detected PC Wi-Fi IP, first-time + bookmark URLs, copy buttons,
phone-storage link export, start/stop server, live phone activity, and
Light / Dark / Auto themes.
"""

import getpass
import json
import os
import socket
import subprocess
import tkinter as tk
import tkinter.font as tkfont
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOGS = HERE / "logs"
PIDFILE = LOGS / "kit.pid"
PREFS = LOGS / "gui_prefs.json"
BEACONS = HERE / "web" / "beacons.log"
SERVED = HERE / "web" / "served.log"

FONT = "DejaVu Sans"
MONO = "DejaVu Sans Mono"

LIGHT = {
    "bg": "#EEF2F7",
    "card": "#FFFFFF",
    "card_alt": "#F8FAFC",
    "border": "#DCE3ED",
    "text": "#0F172A",
    "muted": "#64748B",
    "button_bg": "#F1F5F9",
    "button_hover": "#E2E8F0",
    "accent": "#2563EB",
    "accent_hover": "#1D4ED8",
    "on_accent": "#FFFFFF",
    "success": "#16A34A",
    "success_bg": "#DCFCE7",
    "danger": "#DC2626",
    "danger_hover": "#B91C1C",
    "activity_bg": "#E0E7FF",
    "activity_border": "#C7D2FE",
    "activity_fg": "#3730A3",
    "url_bg": "#F8FAFC",
    "focus": "#93C5FD",
}

DARK = {
    "bg": "#0B1220",
    "card": "#111827",
    "card_alt": "#0F172A",
    "border": "#263244",
    "text": "#F1F5F9",
    "muted": "#94A3B8",
    "button_bg": "#1E293B",
    "button_hover": "#2A3A52",
    "accent": "#60A5FA",
    "accent_hover": "#3B82F6",
    "on_accent": "#0B1220",
    "success": "#4ADE80",
    "success_bg": "#052E16",
    "danger": "#F87171",
    "danger_hover": "#EF4444",
    "activity_bg": "#172554",
    "activity_border": "#1E3A8A",
    "activity_fg": "#BFDBFE",
    "url_bg": "#0B1220",
    "focus": "#3B82F6",
}


def detect_ip() -> str:
    """Read the PC's LAN/Wi-Fi IP automatically (no hardcoded address)."""
    ip = ""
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
    return ip or "127.0.0.1"


def detect_system_theme() -> str:
    """Best-effort detect desktop dark mode for 'Auto'."""
    cmds = [
        ["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
        ["gsettings", "get", "org.cinnamon.desktop.interface", "color-scheme"],
        ["gsettings", "get", "org.gnome.desktop.interface", "gtk-theme"],
        ["gsettings", "get", "org.cinnamon.desktop.interface", "gtk-theme"],
    ]
    for cmd in cmds:
        try:
            out = subprocess.check_output(cmd, text=True, timeout=2, stderr=subprocess.DEVNULL).strip().lower()
            if "prefer-dark" in out or "dark" in out:
                return "dark"
            if "prefer-light" in out:
                return "light"
        except Exception:
            continue
    return "light"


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


class PillButton(tk.Canvas):
    """Rounded flat button with hover state, Material-ish."""

    def __init__(self, parent, text, command, palette, kind="secondary", h=34, pad=18, font_size=10):
        self.text = text
        self.command = command
        self.palette = palette
        self.kind = kind
        self.h = h
        self.font = tkfont.Font(family=FONT, size=font_size, weight="bold")
        w = self.font.measure(text) + pad * 2
        self._btn_w = w
        super().__init__(parent, width=w, height=h, highlightthickness=0, bd=0,
                         bg=parent.cget("bg"), cursor="hand2")
        self._hover = False
        self.bind("<Enter>", self._enter)
        self.bind("<Leave>", self._leave)
        self.bind("<ButtonRelease-1>", self._click)
        self.bind("<Configure>", self._configure)
        self._draw()

    def _colors(self):
        p = self.palette
        if self.kind == "primary":
            return (p["accent_hover"] if self._hover else p["accent"]), p["on_accent"], ""
        if self.kind == "danger":
            return (p["danger_hover"] if self._hover else p["danger"]), "#FFFFFF", ""
        return (p["button_hover"] if self._hover else p["button_bg"]), p["text"], p["border"]

    def _configure(self, event):
        if event.width > 1 and event.width != self._btn_w:
            self._btn_w = event.width
        self._draw()

    def _draw(self):
        fill, fg, outline = self._colors()
        w, h, r = max(2, int(self._btn_w)), self.h, min(10, self.h // 2)
        self.delete("all")
        pts = [r, 0, w - r, 0, w, 0, w, r, w, h - r, w, h, w - r, h,
               r, h, 0, h, 0, h - r, 0, r, 0, 0]
        self.create_polygon(pts, smooth=True, fill=fill, outline=outline, width=1)
        self.create_text(w // 2, h // 2 + 1, text=self.text, fill=fg, font=self.font)

    def _enter(self, _e=None):
        self._hover = True
        self._draw()

    def _leave(self, _e=None):
        self._hover = False
        self._draw()

    def _click(self, e=None):
        if e is not None and not (0 <= e.x <= self.winfo_width() and 0 <= e.y <= self.h):
            return
        if self.command:
            self.command()


class ReentryGui:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("BB 9900 — TLS 1.2 Reentry Kit")
        self.root.geometry("920x780")
        self.root.minsize(720, 540)
        self.root.resizable(True, True)
        self._icon_img = None
        try:
            icon_path = HERE / "icon.png"
            if icon_path.exists():
                self._icon_img = tk.PhotoImage(file=str(icon_path))
                self.root.iconphoto(True, self._icon_img)
        except Exception:
            pass

        self.ip_var = tk.StringVar(value=detect_ip())
        self.status_var = tk.StringVar(value="")
        self.status_detail = tk.StringVar(value="")
        self.activity_var = tk.StringVar(value="No phone activity yet.")
        self.save_status_var = tk.StringVar(
            value="Write both links as REENTRY_LINKS.txt on the phone (SD card or internal memory).")
        self.first_url_var = tk.StringVar()
        self.bookmark_url_var = tk.StringVar()

        self.theme_mode = self._load_theme_mode()
        self.palette = self._effective_palette()
        self.container = None
        self._build_ui()
        self.update_urls()
        self.refresh_status()
        self.root.after(1000, self.poll)

    # ---------- theme ----------
    def _load_theme_mode(self) -> str:
        try:
            data = json.loads(PREFS.read_text())
            m = data.get("theme", "auto")
            if m in ("auto", "light", "dark"):
                return m
        except Exception:
            pass
        return "auto"

    def _save_theme_mode(self) -> None:
        try:
            LOGS.mkdir(parents=True, exist_ok=True)
            PREFS.write_text(json.dumps({"theme": self.theme_mode}))
        except Exception:
            pass

    def _effective_palette(self) -> dict:
        if self.theme_mode == "dark":
            return DARK
        if self.theme_mode == "light":
            return LIGHT
        return DARK if detect_system_theme() == "dark" else LIGHT

    def set_theme(self, mode: str) -> None:
        if mode == self.theme_mode:
            return
        self.theme_mode = mode
        self._save_theme_mode()
        self.palette = self._effective_palette()
        if self.container is not None:
            self.container.destroy()
        self._build_ui()
        self.update_urls()
        self.refresh_status()

    # ---------- UI ----------
    def _build_ui(self) -> None:
        p = self.palette
        self.root.configure(bg=p["bg"])
        self._wrap_labels = []
        self.container = tk.Frame(self.root, bg=p["bg"])
        self.container.pack(fill="both", expand=True)

        # Scrollable content so the window can be resized freely (even small).
        self.canvas = tk.Canvas(self.container, bg=p["bg"], highlightthickness=0, bd=0)
        self.vbar = tk.Scrollbar(self.container, orient="vertical", command=self.canvas.yview,
                                 bg=p["card_alt"], troughcolor=p["bg"], activebackground=p["border"],
                                 highlightthickness=0, bd=0, width=12)
        self.canvas.configure(yscrollcommand=self.vbar.set)
        self.vbar.pack(side="right", fill="y")
        self.canvas.pack(side="left", fill="both", expand=True)
        self._inner = tk.Frame(self.canvas, bg=p["bg"])
        self._canvas_win = self.canvas.create_window((0, 0), window=self._inner, anchor="nw")
        self._inner.bind("<Configure>", self._on_inner_configure)
        self.canvas.bind("<Configure>", self._on_canvas_configure)
        self.canvas.bind_all("<Button-4>", lambda e: self._scroll(-3))
        self.canvas.bind_all("<Button-5>", lambda e: self._scroll(3))
        self.canvas.bind_all("<MouseWheel>", lambda e: self._scroll(-1 if e.delta > 0 else 1))

        outer = tk.Frame(self._inner, bg=p["bg"])
        outer.pack(fill="both", expand=True, padx=24, pady=18)

        # Header
        header = tk.Frame(outer, bg=p["bg"])
        header.pack(fill="x", pady=(0, 14))
        left = tk.Frame(header, bg=p["bg"])
        left.pack(side="left")
        tk.Label(left, text="BB 9900 · Reentry", font=(FONT, 19, "bold"),
                 bg=p["bg"], fg=p["text"]).pack(anchor="w")
        tk.Label(left, text="TLS 1.2 patch helper for the BlackBerry Bold 9900",
                 font=(FONT, 10), bg=p["bg"], fg=p["muted"]).pack(anchor="w", pady=(2, 0))
        right = tk.Frame(header, bg=p["bg"])
        right.pack(side="right", anchor="n")
        tk.Label(right, text="Theme", font=(FONT, 9, "bold"), bg=p["bg"], fg=p["muted"]).pack(anchor="e", pady=(0, 4))
        seg = tk.Frame(right, bg=p["bg"])
        seg.pack()
        for label, mode in (("Auto", "auto"), ("Light", "light"), ("Dark", "dark")):
            PillButton(seg, label, lambda m=mode: self.set_theme(m), p,
                       kind="primary" if self.theme_mode == mode else "secondary",
                       h=30, pad=14, font_size=9).pack(side="left", padx=3)

        # Status card
        status_card = self._card(outer)
        status_row = tk.Frame(status_card, bg=p["card"])
        status_row.pack(fill="x", padx=16, pady=13)
        self.status_dot = tk.Label(status_row, text="●", font=(FONT, 19, "bold"),
                                   bg=p["card"], fg=p["muted"])
        self.status_dot.pack(side="left")
        txt = tk.Frame(status_row, bg=p["card"])
        txt.pack(side="left", padx=(8, 0))
        self.status_label = tk.Label(txt, textvariable=self.status_var, font=(FONT, 12, "bold"),
                                     bg=p["card"], fg=p["text"])
        self.status_label.pack(anchor="w")
        tk.Label(txt, textvariable=self.status_detail, font=(FONT, 9),
                 bg=p["card"], fg=p["muted"]).pack(anchor="w")
        btns = tk.Frame(status_row, bg=p["card"])
        btns.pack(side="right")
        PillButton(btns, "Start server", self.start_server, p, kind="primary", h=34).pack(side="left", padx=4)
        PillButton(btns, "Stop server", self.stop_server, p, kind="secondary", h=34).pack(side="left", padx=4)

        # IP card
        ip_card = self._card(outer)
        ip_row = tk.Frame(ip_card, bg=p["card"])
        ip_row.pack(fill="x", padx=16, pady=12)
        tk.Label(ip_row, text="This PC's Wi-Fi IP", font=(FONT, 10, "bold"),
                 bg=p["card"], fg=p["muted"]).pack(side="left")
        self.ip_label = tk.Label(ip_row, textvariable=self.ip_var, font=(MONO, 15, "bold"),
                                 bg=p["card"], fg=p["accent"])
        self.ip_label.pack(side="left", padx=(12, 12))
        PillButton(ip_row, "Refresh IP", self.refresh_ip, p, kind="secondary", h=30, pad=12, font_size=9).pack(side="left")
        tk.Label(ip_row, text="read automatically from this computer", font=(FONT, 9),
                 bg=p["card"], fg=p["muted"]).pack(side="right")

        # Links card
        links_card = self._card(outer)
        self._link_section(links_card, "FIRST TIME / RESTART", 
                           "Open once in the phone Browser after starting the server (or if a run gets stuck).",
                           self.first_url_var)
        tk.Frame(links_card, bg=p["border"], height=1).pack(fill="x", padx=16)
        self._link_section(links_card, "BOOKMARK — EVERYDAY USE",
                           "Save this as a Browser bookmark. After any reboot: open Browser, tap this bookmark.",
                           self.bookmark_url_var)
        tk.Frame(links_card, bg=p["border"], height=1).pack(fill="x", padx=16)
        save_row = tk.Frame(links_card, bg=p["card"])
        save_row.pack(fill="x", padx=16, pady=12)
        PillButton(save_row, "Save links to phone (.txt)", self.save_links_to_phone, p,
                   kind="secondary", h=34).pack(side="left")
        save_lbl = tk.Label(save_row, textvariable=self.save_status_var, font=(FONT, 9),
                            bg=p["card"], fg=p["muted"], justify="left", anchor="w",
                            wraplength=560)
        save_lbl.pack(side="left", padx=(12, 0), fill="x", expand=True)
        self._wrap_labels.append(save_lbl)

        # Instructions card
        ins_card = self._card(outer)
        ins_inner = tk.Frame(ins_card, bg=p["card"])
        ins_inner.pack(fill="both", expand=True, padx=16, pady=12)
        tk.Label(ins_inner, text="Quick steps", font=(FONT, 11, "bold"),
                 bg=p["card"], fg=p["text"]).pack(anchor="w", pady=(0, 6))
        steps = (
            "1.  Phone Wi-Fi ON, connected to the same Wi-Fi as this computer.",
            "2.  On the phone, open the BlackBerry Browser.",
            "3.  FIRST TIME ONLY: type/open the FIRST TIME link above.",
            "4.  The page runs several stages and reloads itself. If the tab closes, reopen the BOOKMARK link.",
            "5.  Keep the screen awake — usually takes 10–60 seconds.",
            "6.  When the verify page shows GOOGLE_OK / GITHUB_OK / EXAMPLE_OK / WIKI_OK, done.",
            "7.  Bookmark the BOOKMARK link once. Future reboots: open Browser → tap bookmark.",
        )
        for line in steps:
            lbl = tk.Label(ins_inner, text=line, font=(FONT, 10), bg=p["card"], fg=p["text"],
                           anchor="w", justify="left", wraplength=760)
            lbl.pack(fill="x", pady=1)
            self._wrap_labels.append(lbl)

        # Activity bar
        act = tk.Frame(outer, bg=p["activity_bg"], highlightbackground=p["activity_border"],
                       highlightthickness=1)
        act.pack(fill="x", pady=(12, 0))
        tk.Label(act, text="Phone activity", font=(FONT, 9, "bold"),
                 bg=p["activity_bg"], fg=p["activity_fg"]).pack(side="left", padx=(12, 8), pady=8)
        tk.Label(act, textvariable=self.activity_var, font=(FONT, 9),
                 bg=p["activity_bg"], fg=p["activity_fg"], anchor="w").pack(
            side="left", fill="x", expand=True, padx=(0, 12), pady=8)

    def _on_inner_configure(self, _e=None) -> None:
        try:
            self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        except Exception:
            pass

    def _on_canvas_configure(self, event) -> None:
        try:
            self.canvas.itemconfigure(self._canvas_win, width=event.width)
            self._update_wraps(event.width)
            self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        except Exception:
            pass

    def _update_wraps(self, width: int) -> None:
        wrap = max(260, width - 150)
        for lbl in getattr(self, "_wrap_labels", []):
            try:
                lbl.configure(wraplength=wrap)
            except Exception:
                pass

    def _scroll(self, units: int) -> None:
        try:
            self.canvas.yview_scroll(units, "units")
        except Exception:
            pass

    def _card(self, parent) -> tk.Frame:
        p = self.palette
        c = tk.Frame(parent, bg=p["card"], highlightbackground=p["border"], highlightthickness=1, bd=0)
        c.pack(fill="x", pady=(0, 12))
        return c

    def _link_section(self, parent, title: str, hint: str, var: tk.StringVar) -> None:
        p = self.palette
        row = tk.Frame(parent, bg=p["card"])
        row.pack(fill="x", padx=16, pady=(12, 10))
        tk.Label(row, text=title, font=(FONT, 9, "bold"), bg=p["card"], fg=p["accent"]).pack(anchor="w")
        tk.Label(row, text=hint, font=(FONT, 9), bg=p["card"], fg=p["muted"]).pack(anchor="w", pady=(2, 5))
        line = tk.Frame(row, bg=p["card"])
        line.pack(fill="x")
        e = tk.Entry(line, textvariable=var, font=(MONO, 12, "bold"), fg=p["text"],
                     bg=p["url_bg"], readonlybackground=p["url_bg"], relief="flat",
                     highlightthickness=1, highlightbackground=p["border"],
                     highlightcolor=p["focus"], bd=4)
        e.configure(state="readonly")
        e.pack(side="left", fill="x", expand=True)
        PillButton(line, "Copy", lambda v=var: self.copy_to_clipboard(v.get()), p,
                   kind="secondary", h=32, pad=14, font_size=9).pack(side="left", padx=(10, 0))

    # ---------- actions ----------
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
                    if not p.is_dir() or "blackberry" not in p.name.lower():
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
                "No mounted BlackBerry storage found. Connect the phone by USB, enable Media Sync/USB mass storage, then click again."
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
        p = self.palette
        alive, pid = pid_alive()
        if alive:
            self.status_dot.configure(fg=p["success"])
            self.status_var.set("Server running")
            self.status_label.configure(fg=p["success"])
            self.status_detail.set(f"pid {pid} · listening on port 8080")
        else:
            self.status_dot.configure(fg=p["danger"])
            self.status_var.set("Server stopped")
            self.status_label.configure(fg=p["danger"])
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
                cwd=str(HERE), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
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
