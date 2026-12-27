#!/usr/bin/env python3
"""Detect the OS and check or install the host tools needed by the /reentry kit.

Requirements: Python 3 (with Tkinter), OpenSSL (first-run certificates), Git
(only needed to download/update the kit).

CLI:
  python3 deps.py check      # print detected OS + tool status
  python3 deps.py install    # run the automatic install plan (may ask for admin)
"""

from __future__ import annotations

import os
import platform
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import kit

IS_WIN = os.name == "nt"
IS_MAC = sys.platform == "darwin"

LINUX_MANAGERS = {
    "apt-get": {
        "update": ["apt-get", "update"],
        "install": ["apt-get", "install", "-y"],
        "env": "DEBIAN_FRONTEND=noninteractive",
        "pkgs": {"python": "python3", "tkinter": "python3-tk", "openssl": "openssl", "git": "git"},
    },
    "dnf": {
        "install": ["dnf", "install", "-y"],
        "pkgs": {"python": "python3", "tkinter": "python3-tkinter", "openssl": "openssl", "git": "git"},
    },
    "pacman": {
        "install": ["pacman", "-S", "--noconfirm"],
        "pkgs": {"python": "python", "tkinter": "tk", "openssl": "openssl", "git": "git"},
    },
    "zypper": {
        "install": ["zypper", "--non-interactive", "install"],
        "pkgs": {"python": "python3", "tkinter": "python3-tk", "openssl": "openssl", "git": "git"},
    },
    "apk": {
        "update": ["apk", "update"],
        "install": ["apk", "add"],
        "pkgs": {"python": "python3", "tkinter": "tk", "openssl": "openssl", "git": "git"},
    },
}
MANAGER_ORDER = ("apt-get", "dnf", "pacman", "zypper", "apk")


def _linux_release() -> tuple[str, str, str]:
    try:
        data = {}
        for line in Path("/etc/os-release").read_text(errors="replace").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip().strip('"').strip("'")
        return data.get("PRETTY_NAME") or data.get("NAME") or "Linux", data.get("ID", ""), data.get("ID_LIKE", "")
    except Exception:
        return "Linux", "", ""


def _linux_manager():
    for name in MANAGER_ORDER:
        if shutil.which(name):
            return name
    return ""


def os_info() -> dict:
    if IS_WIN:
        try:
            ver = platform.platform(terse=True)
        except Exception:
            ver = "Windows"
        return {"key": "windows", "name": "Windows (" + ver + ")", "manager": "winget"}
    if IS_MAC:
        ver = platform.mac_ver()[0]
        return {"key": "macos", "name": ("macOS " + ver).strip(), "manager": "brew"}
    pretty, distro_id, like = _linux_release()
    mgr = _linux_manager()
    return {"key": "linux", "name": pretty, "manager": mgr or "unknown"}


def find_git():
    """Find a working git; ignores the macOS /usr/bin/git stub without CLT."""
    candidates = []
    p = shutil.which("git")
    if p:
        if IS_MAC and os.path.realpath(p) == "/usr/bin/git":
            try:
                r = subprocess.run(["xcode-select", "-p"], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=2)
                if r.returncode == 0:
                    candidates.append(p)
            except Exception:
                pass
        else:
            candidates.append(p)
    if IS_WIN:
        bases = []
        for var in ("ProgramFiles", "ProgramFiles(x86)"):
            base = os.environ.get(var)
            if base:
                bases.append(base)
        local = os.environ.get("LOCALAPPDATA")
        if local:
            bases.append(os.path.join(local, "Programs"))
        for base in bases:
            candidates.append(os.path.join(base, "Git", "cmd", "git.exe"))
    elif IS_MAC:
        candidates += ["/opt/homebrew/bin/git", "/usr/local/bin/git"]
    else:
        candidates += ["/usr/bin/git", "/usr/local/bin/git"]
    seen = set()
    for c in candidates:
        if not c or c in seen:
            continue
        seen.add(c)
        if os.path.isfile(c):
            return c
    return None


def _cmd_output(argv, timeout: int = 4):
    try:
        r = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, timeout=timeout)
        if r.returncode != 0:
            return None
        return (r.stdout or "").strip()
    except Exception:
        return None


def _build_plan(info: dict, missing: list[str]):
    if not missing:
        return None

    if info["key"] == "linux":
        mgr = info["manager"]
        spec = LINUX_MANAGERS.get(mgr)
        if not spec:
            return {
                "available": False,
                "display": "",
                "manual": "No supported package manager found. Install manually: " + ", ".join(missing),
                "note": "Supported package managers: apt, dnf, pacman, zypper, apk.",
            }
        packages = []
        for key in missing:
            pkg = spec["pkgs"].get(key)
            if not pkg:
                return {
                    "available": False,
                    "display": "",
                    "manual": "No package mapping for " + key + " on " + mgr + ". Install it manually.",
                    "note": "",
                }
            if pkg not in packages:
                packages.append(pkg)
        steps = []
        if spec.get("update"):
            steps.append(" ".join(shlex.quote(x) for x in spec["update"]))
        steps.append(" ".join(shlex.quote(x) for x in spec["install"] + packages))
        env = spec.get("env")
        if env:
            steps = [env + " " + step for step in steps]
        script = " && ".join(steps)
        display = ("sudo " if hasattr(os, "geteuid") and os.geteuid() != 0 else "") + script
        note = "Linux will ask for your administrator password." if display.startswith("sudo ") else ""
        return {
            "available": True,
            "kind": "linux",
            "script": script,
            "packages": packages,
            "display": display,
            "manual": display,
            "note": note,
        }

    if info["key"] == "macos":
        brew = shutil.which("brew")
        if not brew:
            for c in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew"):
                if os.path.isfile(c):
                    brew = c
                    break
        if set(missing) <= {"openssl", "git"}:
            if brew and "openssl" in missing:
                formulae = ["openssl"] + (["git"] if "git" in missing else [])
                display = "brew install " + " ".join(formulae)
                return {
                    "available": True,
                    "kind": "macos_brew",
                    "steps": [[brew, "install", *formulae]],
                    "display": display,
                    "manual": display,
                    "note": "Homebrew may take a few minutes; no password is usually needed.",
                }
            if set(missing) == {"git"}:
                display = "xcode-select --install"
                return {
                    "available": True,
                    "kind": "macos_xcode",
                    "steps": [["xcode-select", "--install"]],
                    "display": display,
                    "manual": display,
                    "note": "Finish the macOS Command Line Tools window, then click Check again.",
                }
        manual = "Install Homebrew from https://brew.sh, then run: brew install openssl git"
        return {
            "available": False,
            "display": "",
            "manual": manual,
            "note": "macOS needs Homebrew to install OpenSSL automatically.",
        }

    if info["key"] == "windows":
        if set(missing) <= {"openssl", "git"}:
            winget = shutil.which("winget")
            if winget:
                display = "winget install --id Git.Git -e --source winget"
                return {
                    "available": True,
                    "kind": "windows_winget",
                    "steps": [[winget, "install", "--id", "Git.Git", "-e", "--source", "winget",
                               "--accept-package-agreements", "--accept-source-agreements"]],
                    "display": display,
                    "manual": display,
                    "note": "Git for Windows includes OpenSSL. Windows may ask for permission (UAC).",
                }
            choco = shutil.which("choco")
            if choco:
                display = "choco install git -y"
                return {
                    "available": True,
                    "kind": "windows_choco",
                    "steps": [[choco, "install", "git", "-y"]],
                    "display": display,
                    "manual": display,
                    "note": "Git for Windows includes OpenSSL. Windows may ask for permission (UAC).",
                }
        manual = "Install Git for Windows from https://git-scm.com/download/win (it includes OpenSSL), then click Check again."
        return {"available": False, "display": "", "manual": manual, "note": manual}

    manual = "Install the missing tools manually, then click Check again."
    return {"available": False, "display": "", "manual": manual, "note": manual}


def check_requirements() -> dict:
    info = os_info()
    tools: dict[str, dict] = {}

    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    tools["python"] = {
        "key": "python", "name": "Python", "ok": sys.version_info >= (3, 8),
        "version": py_ver, "path": sys.executable or "",
    }

    tk_ver = ""
    tk_ok = False
    try:
        import tkinter
        tk_ver = str(tkinter.TkVersion)
        tk_ok = True
    except Exception:
        pass
    tools["tkinter"] = {"key": "tkinter", "name": "Tkinter", "ok": tk_ok, "version": tk_ver, "path": ""}

    openssl = kit.find_openssl()
    ssl_out = _cmd_output([openssl, "version"]) if openssl else None
    ssl_ver = ""
    if ssl_out:
        parts = ssl_out.splitlines()[0].split()
        ssl_ver = parts[1] if len(parts) >= 2 else ssl_out
    tools["openssl"] = {
        "key": "openssl", "name": "OpenSSL", "ok": bool(openssl and ssl_out),
        "version": ssl_ver, "path": openssl or "",
    }

    git = find_git()
    git_out = _cmd_output([git, "--version"]) if git else None
    git_ver = git_out.split()[-1] if git_out else ""
    tools["git"] = {
        "key": "git", "name": "Git", "ok": bool(git and git_out),
        "version": git_ver, "path": git or "",
    }

    missing = [k for k in ("python", "tkinter", "openssl", "git") if not tools[k]["ok"]]
    state = {"os": info, "tools": tools, "missing": missing, "plan": None}
    state["plan"] = _build_plan(info, missing)
    return state


def _run_logged(argv: list[str], log_fh, timeout: int = 900) -> int:
    log_fh.write("$ " + " ".join(shlex.quote(str(a)) for a in argv) + "\n")
    log_fh.flush()
    try:
        r = subprocess.run(argv, stdout=log_fh, stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL, timeout=timeout)
        log_fh.write("[exit " + str(r.returncode) + "]\n")
        log_fh.flush()
        return r.returncode
    except Exception as e:
        log_fh.write("[error " + str(e) + "]\n")
        log_fh.flush()
        return -1


def run_install(plan: dict, log_path) -> tuple[bool, str]:
    if not plan or not plan.get("available"):
        manual = (plan or {}).get("manual") or "No automatic install command is available."
        return False, manual
    log_path = Path(log_path)
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_fh = open(log_path, "a", encoding="utf-8", errors="replace")
    except Exception as e:
        return False, "Could not open install log: " + str(e)
    try:
        log_fh.write("\n=== install started ===\n")
        log_fh.flush()
        kind = plan.get("kind", "")
        if kind == "linux":
            script = plan["script"]
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                argv = ["sh", "-c", script]
            elif shutil.which("pkexec"):
                argv = ["pkexec", "sh", "-c", script]
            else:
                argv = None
                sudo = shutil.which("sudo")
                if sudo:
                    probe = subprocess.run([sudo, "-n", "true"], stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL)
                    if probe.returncode == 0:
                        argv = [sudo, "sh", "-c", script]
                if argv is None:
                    return False, ("Run in a terminal: " + plan.get("manual", script) +
                                   " (graphical password prompt needs pkexec)")
            rc = _run_logged(argv, log_fh)
            if rc == 0:
                return True, "Finished. If a tool still shows MISSING, restart the app."
            if rc in (126, 127):
                return False, "Install was cancelled or not authorised. You can run in a terminal: " + plan.get("manual", script)
            return False, "Command failed (exit " + str(rc) + "). See logs/deps_install.log for details."
        if kind == "macos_xcode":
            rc = _run_logged(plan["steps"][0], log_fh, timeout=120)
            if rc == 0:
                return True, "Command Line Tools installer opened. Finish it, then click Check again."
            return False, "Could not open the Command Line Tools installer (exit " + str(rc) + ")."
        if kind in ("macos_brew", "windows_winget", "windows_choco"):
            for step in plan["steps"]:
                rc = _run_logged(step, log_fh)
                if rc != 0:
                    return False, "Command failed (exit " + str(rc) + "). See logs/deps_install.log for details."
            return True, "Finished. If a tool still shows MISSING, restart the app."
        return False, "Unknown install plan."
    finally:
        try:
            log_fh.write("=== install finished ===\n")
            log_fh.close()
        except Exception:
            pass


def format_state(state: dict) -> str:
    lines = ["OS: " + state["os"]["name"] + "  (package manager: " + state["os"]["manager"] + ")"]
    for key in ("python", "tkinter", "openssl", "git"):
        t = state["tools"][key]
        status = "OK     " if t["ok"] else "MISSING"
        ver = (" " + t["version"]) if t["version"] else ""
        path = ("  " + t["path"]) if t["path"] else ""
        lines.append(f"  [{status}] {t['name']}{ver}{path}")
    if state["missing"]:
        plan = state.get("plan") or {}
        lines.append("")
        if plan.get("available"):
            lines.append("Install with: " + plan.get("display", ""))
            if plan.get("note"):
                lines.append(plan["note"])
        else:
            lines.append(plan.get("manual") or "Install the missing tools manually.")
    else:
        lines.append("All requirements are installed.")
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "check"
    state = check_requirements()
    if cmd == "check":
        print(format_state(state))
        return 0
    if cmd == "install":
        plan = state.get("plan")
        if not state["missing"]:
            print("All requirements are already installed.")
            return 0
        ok, msg = run_install(plan, Path(__file__).resolve().parent / "logs" / "deps_install.log")
        print(msg)
        if ok:
            print(format_state(check_requirements()))
        return 0 if ok else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
