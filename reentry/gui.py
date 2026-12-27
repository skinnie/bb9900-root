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
import sys
import threading
import tkinter as tk
import tkinter.font as tkfont
from tkinter import messagebox
from pathlib import Path

import deps
import kit

HERE = Path(__file__).resolve().parent
LOGS = HERE / "logs"
PIDFILE = LOGS / "kit.pid"
PREFS = LOGS / "gui_prefs.json"
BEACONS = HERE / "web" / "beacons.log"
SERVED = HERE / "web" / "served.log"

FONT = "DejaVu Sans"
MONO = "DejaVu Sans Mono"

LIGHT = {
    "bg": "#F4F5F7",
    "card": "#FFFFFF",
    "card_alt": "#FAFAFB",
    "border": "#E4E6EB",
    "text": "#1F2328",
    "muted": "#6E7781",
    "button_bg": "#F6F8FA",
    "button_hover": "#EDEFF2",
    "accent": "#24292F",
    "accent_hover": "#111418",
    "on_accent": "#FFFFFF",
    "success": "#2DA44E",
    "success_bg": "#DCFCE7",
    "danger": "#CF222E",
    "danger_hover": "#A40E26",
    "activity_bg": "#FFFFFF",
    "activity_border": "#E4E6EB",
    "activity_fg": "#57606A",
    "url_bg": "#F6F8FA",
    "focus": "#8C959F",
}

DARK = {
    "bg": "#0D1117",
    "card": "#161B22",
    "card_alt": "#0D1117",
    "border": "#30363D",
    "text": "#E6EDF3",
    "muted": "#8B949E",
    "button_bg": "#21262D",
    "button_hover": "#30363D",
    "accent": "#E6EDF3",
    "accent_hover": "#FFFFFF",
    "on_accent": "#0D1117",
    "success": "#3FB950",
    "success_bg": "#12261E",
    "danger": "#F85149",
    "danger_hover": "#DA3633",
    "activity_bg": "#161B22",
    "activity_border": "#30363D",
    "activity_fg": "#8B949E",
    "url_bg": "#0D1117",
    "focus": "#58A6FF",
}


def detect_ip() -> str:
    return kit.detect_ip()


def detect_system_theme() -> str:
    return kit.detect_system_theme()


def pid_alive() -> tuple[bool, str]:
    alive, st = kit.status()
    if alive:
        return True, str(st.get("pid", ""))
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

    def __init__(self, parent, text, command, palette, kind="secondary", h=28, pad=13, font_size=9):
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
        self.root.geometry("860x700")
        self.root.minsize(680, 500)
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
        self.os_var = tk.StringVar(value="")
        self.deps_var = tk.StringVar(value="")
        self.deps_result_var = tk.StringVar(value="")
        self.sys_state = None
        self._installing = False

        self.theme_mode = self._load_theme_mode()
        self.palette = self._effective_palette()
        self.container = None
        self._build_ui()
        self.update_urls()
        self.refresh_status()
        self.refresh_system(clear_result=True)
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
        self.refresh_system()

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
        outer.pack(fill="both", expand=True, padx=20, pady=14)

        # Header
        header = tk.Frame(outer, bg=p["bg"])
        header.pack(fill="x", pady=(0, 10))
        left = tk.Frame(header, bg=p["bg"])
        left.pack(side="left")
        tk.Label(left, text="BB 9900 · Reentry", font=(FONT, 15, "bold"),
                 bg=p["bg"], fg=p["text"]).pack(anchor="w")
        tk.Label(left, text="TLS 1.2 patch helper for the BlackBerry Bold 9900",
                 font=(FONT, 8), bg=p["bg"], fg=p["muted"]).pack(anchor="w", pady=(2, 0))
        right = tk.Frame(header, bg=p["bg"])
        right.pack(side="right", anchor="n")
        tk.Label(right, text="Theme", font=(FONT, 8, "bold"), bg=p["bg"], fg=p["muted"]).pack(anchor="e", pady=(0, 3))
        seg = tk.Frame(right, bg=p["bg"])
        seg.pack()
        for label, mode in (("Auto", "auto"), ("Light", "light"), ("Dark", "dark")):
            PillButton(seg, label, lambda m=mode: self.set_theme(m), p,
                       kind="primary" if self.theme_mode == mode else "secondary",
                       h=26, pad=11, font_size=8).pack(side="left", padx=2)

        # Status card
        status_card = self._card(outer)
        status_row = tk.Frame(status_card, bg=p["card"])
        status_row.pack(fill="x", padx=13, pady=10)
        self.status_dot = tk.Label(status_row, text="●", font=(FONT, 15, "bold"),
                                   bg=p["card"], fg=p["muted"])
        self.status_dot.pack(side="left")
        txt = tk.Frame(status_row, bg=p["card"])
        txt.pack(side="left", padx=(8, 0))
        self.status_label = tk.Label(txt, textvariable=self.status_var, font=(FONT, 10, "bold"),
                                     bg=p["card"], fg=p["text"])
        self.status_label.pack(anchor="w")
        tk.Label(txt, textvariable=self.status_detail, font=(FONT, 8),
                 bg=p["card"], fg=p["muted"]).pack(anchor="w")
        btns = tk.Frame(status_row, bg=p["card"])
        btns.pack(side="right")
        PillButton(btns, "Start server", self.start_server, p, kind="primary", h=28).pack(side="left", padx=3)
        PillButton(btns, "Stop server", self.stop_server, p, kind="secondary", h=28).pack(side="left", padx=3)

        # IP card
        ip_card = self._card(outer)
        ip_row = tk.Frame(ip_card, bg=p["card"])
        ip_row.pack(fill="x", padx=13, pady=9)
        tk.Label(ip_row, text="This PC's Wi-Fi IP", font=(FONT, 10, "bold"),
                 bg=p["card"], fg=p["muted"]).pack(side="left")
        self.ip_label = tk.Label(ip_row, textvariable=self.ip_var, font=(MONO, 10, "bold"),
                                 bg=p["card"], fg=p["accent"])
        self.ip_label.pack(side="left", padx=(12, 12))
        PillButton(ip_row, "Refresh IP", self.refresh_ip, p, kind="secondary", h=26, pad=10, font_size=8).pack(side="left")
        tk.Label(ip_row, text="read automatically from this computer", font=(FONT, 8),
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
        save_row.pack(fill="x", padx=13, pady=9)
        PillButton(save_row, "Save links to phone (.txt)", self.save_links_to_phone, p,
                   kind="secondary", h=28).pack(side="left")
        save_lbl = tk.Label(save_row, textvariable=self.save_status_var, font=(FONT, 8),
                            bg=p["card"], fg=p["muted"], justify="left", anchor="w",
                            wraplength=560)
        save_lbl.pack(side="left", padx=(12, 0), fill="x", expand=True)
        self._wrap_labels.append(save_lbl)

        # Instructions card
        ins_card = self._card(outer)
        ins_inner = tk.Frame(ins_card, bg=p["card"])
        ins_inner.pack(fill="both", expand=True, padx=13, pady=9)
        tk.Label(ins_inner, text="Quick steps", font=(FONT, 10, "bold"),
                 bg=p["card"], fg=p["text"]).pack(anchor="w", pady=(0, 4))
        req_hint = tk.Label(
            ins_inner,
            text="Requirements: Python 3 + Tkinter (this app), OpenSSL (first-run certificates), "
                 "Git (only to download/update the kit). Use System check below if anything is missing.",
            font=(FONT, 8), bg=p["card"], fg=p["muted"], anchor="w", justify="left",
            wraplength=760)
        req_hint.pack(fill="x", pady=(0, 4))
        self._wrap_labels.append(req_hint)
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
            lbl = tk.Label(ins_inner, text=line, font=(FONT, 8), bg=p["card"], fg=p["text"],
                           anchor="w", justify="left", wraplength=760)
            lbl.pack(fill="x", pady=0)
            self._wrap_labels.append(lbl)

        # System check card
        sys_card = self._card(outer)
        sys_inner = tk.Frame(sys_card, bg=p["card"])
        sys_inner.pack(fill="x", padx=13, pady=9)
        sys_head = tk.Frame(sys_inner, bg=p["card"])
        sys_head.pack(fill="x")
        tk.Label(sys_head, text="System check", font=(FONT, 10, "bold"),
                 bg=p["card"], fg=p["text"]).pack(side="left")
        tk.Label(sys_head, textvariable=self.os_var, font=(FONT, 8),
                 bg=p["card"], fg=p["muted"]).pack(side="left", padx=(8, 0))
        self.deps_label = tk.Label(sys_inner, textvariable=self.deps_var, font=(FONT, 8),
                                   bg=p["card"], fg=p["muted"], anchor="w", justify="left",
                                   wraplength=760)
        self.deps_label.pack(fill="x", pady=(4, 0))
        self._wrap_labels.append(self.deps_label)
        sys_note = tk.Label(
            sys_inner,
            text="OpenSSL is needed once to create local certificates. Git is only needed to "
                 "download or update the kit. Missing tools can be installed automatically.",
            font=(FONT, 8), bg=p["card"], fg=p["muted"], anchor="w", justify="left",
            wraplength=760)
        sys_note.pack(fill="x", pady=(2, 4))
        self._wrap_labels.append(sys_note)
        self._sys_btn_row = tk.Frame(sys_inner, bg=p["card"])
        self._sys_btn_row.pack(fill="x")
        self.sys_result_label = tk.Label(sys_inner, textvariable=self.deps_result_var, font=(FONT, 8),
                                         bg=p["card"], fg=p["muted"], anchor="w", justify="left",
                                         wraplength=760)
        self.sys_result_label.pack(fill="x", pady=(4, 0))
        self._wrap_labels.append(self.sys_result_label)

        # Activity bar
        act = tk.Frame(outer, bg=p["activity_bg"], highlightbackground=p["activity_border"],
                       highlightthickness=1)
        act.pack(fill="x", pady=(12, 0))
        tk.Label(act, text="Phone activity", font=(FONT, 8, "bold"),
                 bg=p["activity_bg"], fg=p["activity_fg"]).pack(side="left", padx=(12, 8), pady=6)
        tk.Label(act, textvariable=self.activity_var, font=(FONT, 8),
                 bg=p["activity_bg"], fg=p["activity_fg"], anchor="w").pack(
            side="left", fill="x", expand=True, padx=(0, 12), pady=6)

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
        c.pack(fill="x", pady=(0, 9))
        return c

    def _link_section(self, parent, title: str, hint: str, var: tk.StringVar) -> None:
        p = self.palette
        row = tk.Frame(parent, bg=p["card"])
        row.pack(fill="x", padx=13, pady=(9, 8))
        tk.Label(row, text=title, font=(FONT, 8, "bold"), bg=p["card"], fg=p["accent"]).pack(anchor="w")
        tk.Label(row, text=hint, font=(FONT, 8), bg=p["card"], fg=p["muted"]).pack(anchor="w", pady=(1, 4))
        line = tk.Frame(row, bg=p["card"])
        line.pack(fill="x")
        e = tk.Entry(line, textvariable=var, font=(MONO, 10, "bold"), fg=p["text"],
                     bg=p["url_bg"], readonlybackground=p["url_bg"], relief="flat",
                     highlightthickness=1, highlightbackground=p["border"],
                     highlightcolor=p["focus"], bd=4)
        e.configure(state="readonly")
        e.pack(side="left", fill="x", expand=True)
        PillButton(line, "Copy", lambda v=var: self.copy_to_clipboard(v.get()), p,
                   kind="secondary", h=26, pad=10, font_size=8).pack(side="left", padx=(8, 0))

    # ---------- system / requirements ----------
    def refresh_system(self, clear_result: bool = False) -> None:
        try:
            state = deps.check_requirements()
        except Exception as e:
            self.deps_var.set("System check failed: " + str(e))
            return
        self.sys_state = state
        p = self.palette
        self.os_var.set("· " + state["os"]["name"])
        parts = []
        for key in ("python", "tkinter", "openssl", "git"):
            t = state["tools"][key]
            if t["ok"]:
                ver = (" " + t["version"]) if t["version"] else ""
                parts.append(t["name"] + ver + " ✓")
            else:
                parts.append(t["name"] + " MISSING")
        missing = state.get("missing", [])
        missing_names = [state["tools"][k]["name"] for k in missing]
        if missing:
            self.deps_var.set("Missing: " + ", ".join(missing_names) + "   |   " + " · ".join(parts))
            try:
                self.deps_label.configure(fg=p["danger"])
            except Exception:
                pass
        else:
            self.deps_var.set(" · ".join(parts) + "   —   everything needed is installed.")
            try:
                self.deps_label.configure(fg=p["muted"])
            except Exception:
                pass
        if clear_result:
            self.deps_result_var.set("")
        row = getattr(self, "_sys_btn_row", None)
        if row is None:
            return
        for w in list(row.winfo_children()):
            w.destroy()
        plan = state.get("plan") or {}
        if missing:
            if self._installing:
                PillButton(row, "Installing…", None, p, kind="secondary",
                           h=26, pad=10, font_size=8).pack(side="left")
            elif plan.get("available"):
                PillButton(row, "Install missing", self.install_deps, p, kind="primary",
                           h=26, pad=10, font_size=8).pack(side="left")
                PillButton(row, "Check again", lambda: self.refresh_system(clear_result=True), p,
                           kind="secondary", h=26, pad=10, font_size=8).pack(side="left", padx=(6, 0))
            else:
                PillButton(row, "Check again", lambda: self.refresh_system(clear_result=True), p,
                           kind="secondary", h=26, pad=10, font_size=8).pack(side="left")
                if not self.deps_result_var.get().strip():
                    self.deps_result_var.set(plan.get("note") or plan.get("manual") or "")
        else:
            PillButton(row, "Check again", lambda: self.refresh_system(clear_result=True), p,
                       kind="secondary", h=26, pad=10, font_size=8).pack(side="left")

    def install_deps(self) -> None:
        if self._installing:
            return
        state = self.sys_state or deps.check_requirements()
        plan = state.get("plan") or {}
        missing = state.get("missing", [])
        if not missing:
            self.deps_result_var.set("All requirements are already installed.")
            return
        if not plan.get("available"):
            self.deps_result_var.set(plan.get("manual") or plan.get("note") or "Automatic install is not available.")
            return
        names = [state["tools"][k]["name"] for k in missing]
        msg = (
            "Detected: " + state["os"]["name"] + "\n\n"
            "Install missing: " + ", ".join(names) + "\n\n"
            "Command:\n  " + plan.get("display", "") + "\n\n"
            + (plan.get("note", "") + "\n\n" if plan.get("note") else "")
            + "Continue?"
        )
        try:
            if not messagebox.askyesno("Install requirements", msg, parent=self.root):
                return
        except Exception:
            pass
        self._installing = True
        self.deps_result_var.set("Installing " + ", ".join(names) + "…")
        self.refresh_system()
        log_path = LOGS / "deps_install.log"
        self._install_result = {}

        def worker():
            try:
                self._install_result["value"] = deps.run_install(plan, log_path)
            except Exception as e:
                self._install_result["value"] = (False, str(e))

        self._install_thread = threading.Thread(target=worker, daemon=True)
        self._install_thread.start()
        self.root.after(150, self._poll_install)

    def _poll_install(self) -> None:
        t = getattr(self, "_install_thread", None)
        if t is not None and t.is_alive():
            self.root.after(150, self._poll_install)
            return
        res = (getattr(self, "_install_result", {}) or {}).get("value")
        if res is None:
            res = (False, "install process stopped unexpectedly")
        self._install_result = {}
        self._install_finished(*res)

    def _install_finished(self, ok: bool, output: str) -> None:
        self._installing = False
        self.refresh_system(clear_result=True)
        if ok:
            self.deps_result_var.set(output or "Installed.")
            self.activity_var.set("Requirements installed.")
        else:
            self.deps_result_var.set("Install failed: " + (output or "see logs/deps_install.log"))
            self.activity_var.set("Install failed — see System check.")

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
        """Find mounted BlackBerry storage on Linux, macOS or Windows."""
        roots: list[Path] = []
        seen = set()

        def add_if_bb(p: Path) -> None:
            try:
                if not p.is_dir() or not os.access(p, os.W_OK):
                    return
                if p in seen:
                    return
                seen.add(p)
                roots.append(p)
            except Exception:
                pass

        if os.name == "nt":
            import ctypes
            import string
            k32 = ctypes.windll.kernel32
            for letter in string.ascii_uppercase:
                root = Path(f"{letter}:\\")
                try:
                    if not root.exists():
                        continue
                    buf = ctypes.create_unicode_buffer(261)
                    ok = k32.GetVolumeInformationW(str(root), buf, 261, None, None, None, None, 0)
                    label = buf.value if ok else ""
                    bbdir = root / "BlackBerry"
                    if "BLACKBERRY" in label.upper() or bbdir.is_dir():
                        add_if_bb(bbdir if bbdir.is_dir() else root)
                except Exception:
                    continue
        elif sys.platform == "darwin":
            vols = Path("/Volumes")
            try:
                for p in vols.iterdir():
                    try:
                        if not p.is_dir():
                            continue
                        bbdir = p / "BlackBerry"
                        if "blackberry" in p.name.lower() or bbdir.is_dir():
                            add_if_bb(bbdir if bbdir.is_dir() else p)
                    except Exception:
                        continue
            except Exception:
                pass
        else:
            user = getpass.getuser() if hasattr(getpass, "getuser") else os.environ.get("USER", "")
            bases = [Path("/media") / user, Path("/run/media") / user, Path("/media"), Path("/mnt")]
            for base in bases:
                try:
                    if not base.is_dir():
                        continue
                    for p in base.iterdir():
                        if p.is_dir() and "blackberry" in p.name.lower():
                            add_if_bb(p)
                except Exception:
                    continue

        targets: list[Path] = []
        for r in sorted(set(roots)):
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
        try:
            alive, _ = pid_alive()
            if alive:
                self.refresh_status()
                return
            st = kit.start_servers(background=True)
            self.ip_var.set(st.get("ip") or detect_ip())
            self.update_urls()
            self.activity_var.set("Server started.")
            self.root.after(300, self.refresh_status)
        except Exception as e:
            self.activity_var.set("Start failed: " + str(e))

    def stop_server(self) -> None:
        try:
            kit.stop_servers()
        except Exception:
            pass
        self.root.after(300, self.refresh_status)


def main() -> None:
    root = tk.Tk()
    ReentryGui(root)
    root.mainloop()


if __name__ == "__main__":
    main()
