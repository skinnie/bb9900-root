#!/usr/bin/env python3
"""Cross-platform controller for the BB 9900 TLS 1.2 /reentry kit.

Works on Linux, macOS and Windows using Python 3 + OpenSSL.
Usage:
  python3 kit.py run      # foreground server (prints URL, Ctrl-C stops)
  python3 kit.py start    # background / detached server
  python3 kit.py stop     # stop a running kit
  python3 kit.py status   # print running status + URLs
"""

import ctypes
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
LOGS = HERE / "logs"
CERTS = HERE / "certs"
STATE_FILE = LOGS / "kit.json"
PIDFILE = LOGS / "kit.pid"
URL_FILE = LOGS / "url.txt"
PLAIN_FILE = LOGS / "plain_url.txt"
PORTS = [8080, 8443, 8444, 8445, 8464, 8465, 8466, 8467, 8468, 8469, 9464]
IS_WIN = os.name == "nt"
IS_MAC = sys.platform == "darwin"


def load_config() -> dict:
    cfg = {}
    path = HERE / "config.env"
    try:
        if path.exists():
            for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    except Exception:
        pass
    return cfg


def detect_ip() -> str:
    """Read this PC's LAN/Wi-Fi IP automatically; config.env HOST_IP overrides it."""
    cfg_ip = load_config().get("HOST_IP", "").strip()
    if cfg_ip:
        return cfg_ip
    ip = ""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
        finally:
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
    """Return 'dark' or 'light' from the OS setting for GUI Auto theme."""
    if IS_WIN:
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                                 r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize")
            val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
            winreg.CloseKey(key)
            return "light" if int(val) else "dark"
        except Exception:
            return "light"
    if IS_MAC:
        try:
            out = subprocess.check_output(
                ["defaults", "read", "-g", "AppleInterfaceStyle"],
                text=True, timeout=2, stderr=subprocess.DEVNULL).strip().lower()
            return "dark" if "dark" in out else "light"
        except Exception:
            return "light"
    # Linux (GNOME / Cinnamon)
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


def pid_alive(pid: int) -> bool:
    if not pid or pid <= 0:
        return False
    if IS_WIN:
        try:
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            k32 = ctypes.windll.kernel32
            h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not h:
                return False
            try:
                code = ctypes.c_ulong(0)
                if not k32.GetExitCodeProcess(h, ctypes.byref(code)):
                    return False
                return code.value == STILL_ACTIVE
            finally:
                k32.CloseHandle(h)
        except Exception:
            return False
    try:
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


def _state() -> dict:
    try:
        if STATE_FILE.exists():
            data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
    except Exception:
        pass
    return {}


def _write_state(data: dict) -> None:
    LOGS.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(json.dumps(data), encoding="utf-8")
    try:
        PIDFILE.write_text(str(data.get("pid", "")), encoding="utf-8")
    except Exception:
        pass


def status():
    """Return (alive: bool, state: dict)."""
    st = _state()
    pid = int(st.get("pid", 0) or 0)
    if pid_alive(pid):
        # Also make sure the state still points to our dyn server if possible.
        if not IS_WIN:
            try:
                cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace")
                if "dyn_server_v2.py" not in cmd:
                    return False, {}
            except Exception:
                pass
        return True, st
    return False, {}


def _tail(path: Path, n: int = 8) -> str:
    try:
        lines = path.read_text(errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except Exception:
        return ""


def find_openssl():
    """Find openssl on PATH or in common Git/Homebrew install locations."""
    p = shutil.which("openssl")
    if p:
        return p
    candidates = []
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
            candidates.append(os.path.join(base, "Git", "usr", "bin", "openssl.exe"))
            candidates.append(os.path.join(base, "Git", "mingw64", "bin", "openssl.exe"))
    elif IS_MAC:
        candidates = [
            "/opt/homebrew/bin/openssl",
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/usr/local/bin/openssl",
            "/usr/local/opt/openssl@3/bin/openssl",
            "/usr/bin/openssl",
        ]
    else:
        candidates = ["/usr/bin/openssl", "/usr/local/bin/openssl", "/bin/openssl", "/snap/bin/openssl"]
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def _ssl_bin():
    return find_openssl()


def ensure_certs() -> None:
    CERTS.mkdir(parents=True, exist_ok=True)
    need_rsa = not (CERTS / "server.key").exists() or not (CERTS / "server.pem").exists()
    need_ec = not (CERTS / "ec_server.key").exists() or not (CERTS / "ec_server.pem").exists()
    if not need_rsa and not need_ec:
        return
    openssl = _ssl_bin()
    if not openssl:
        raise RuntimeError(
            "OpenSSL command not found. Install OpenSSL (or Git for Windows, which includes openssl) "
            "and make sure 'openssl' is on PATH, then start again."
        )
    def run_openssl(args, alt_args):
        try:
            subprocess.run(args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except subprocess.CalledProcessError:
            # Older OpenSSL/LibreSSL (e.g. macOS) may not support -addext.
            subprocess.run(alt_args, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    if need_rsa:
        base = [openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                "-keyout", str(CERTS / "server.key"), "-out", str(CERTS / "server.pem"),
                "-subj", "/CN=bb9900-reentry-test"]
        run_openssl(base + ["-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], base)
        shutil.copyfile(CERTS / "server.pem", CERTS / "server_sni.pem")
        shutil.copyfile(CERTS / "server.key", CERTS / "server_sni.key")
    if need_ec:
        subprocess.run(
            [openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout",
             "-out", str(CERTS / "ec_server.key")],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        base = [openssl, "req", "-x509", "-new", "-key", str(CERTS / "ec_server.key"),
                "-out", str(CERTS / "ec_server.pem"), "-days", "3650",
                "-subj", "/CN=bb9900-reentry-test-ec"]
        run_openssl(base + ["-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], base)


def _ports_busy() -> list[int]:
    busy = []
    for p in PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("0.0.0.0", p))
        except OSError:
            busy.append(p)
        finally:
            s.close()
    return busy


def _log_fh(name: str):
    LOGS.mkdir(parents=True, exist_ok=True)
    return open(LOGS / f"{name}.out", "ab")


def _spawn_detached(args: list[str], log_name: str, env: dict) -> subprocess.Popen:
    f = _log_fh(log_name)
    kwargs = dict(cwd=str(HERE), env=env, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT)
    if IS_WIN:
        kwargs["creationflags"] = 0x00000200 | 0x08000000  # CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
    else:
        kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(args, **kwargs)
    finally:
        f.close()
    return proc


def start_servers(background: bool = True) -> dict:
    alive, st = status()
    if alive:
        return st
    LOGS.mkdir(parents=True, exist_ok=True)
    busy = _ports_busy()
    if busy:
        raise RuntimeError("Ports already in use: " + ", ".join(map(str, busy)) +
                           ". Stop the other server/kit first.")
    ensure_certs()
    ip = detect_ip()
    url = f"http://{ip}:8080/reentry?force=1"
    plain = f"http://{ip}:8080/reentry"
    URL_FILE.write_text(url + "\n", encoding="utf-8")
    PLAIN_FILE.write_text(plain + "\n", encoding="utf-8")

    py = sys.executable or "python3"
    servers_dir = HERE / "servers"
    certs = CERTS
    specs = [
        ("sni8443", [py, str(servers_dir / "sni_server_8443.py")]),
        ("tls8445", [py, str(servers_dir / "tls12_server_8445.py")]),
        ("cap8444", [py, str(servers_dir / "raw_tls12_capture.py")]),
        ("ecgcm9464", [py, str(servers_dir / "ecgcm_server.py"), "9464",
                       "ECDHE-RSA-AES128-SHA256", str(certs / "server.pem"), str(certs / "server.key")]),
        ("ecgcm8465", [py, str(servers_dir / "ecgcm_server.py"), "8465",
                       "ECDHE-ECDSA-AES128-SHA256", str(certs / "ec_server.pem"), str(certs / "ec_server.key")]),
        ("ecgcm8466", [py, str(servers_dir / "ecgcm_server.py"), "8466",
                       "ECDHE-RSA-AES128-GCM-SHA256", str(certs / "server.pem"), str(certs / "server.key")]),
        ("ecgcm8467", [py, str(servers_dir / "ecgcm_server.py"), "8467",
                       "ECDHE-ECDSA-AES128-GCM-SHA256", str(certs / "ec_server.pem"), str(certs / "ec_server.key")]),
        ("proxy8464", [py, str(servers_dir / "tls_proxy_log.py"), "8464", "9464",
                       str(LOGS / "proxy8464.log")]),
        ("proxy8468", [py, str(servers_dir / "tls_proxy_log.py"), "8468", "8466",
                       str(LOGS / "proxy8468.log")]),
        ("proxy8469", [py, str(servers_dir / "tls_proxy_log.py"), "8469", "8467",
                       str(LOGS / "proxy8469.log")]),
    ]
    env = dict(os.environ)
    env.pop("PORT", None)  # test servers use their own default ports
    env.update({
        "WEB_ROOT": str(HERE / "web"),
        "HOST_IP": ip,
        "PYTHONUNBUFFERED": "1",
    })
    dyn_env = dict(env)
    dyn_env["PORT"] = "8080"
    procs: list[tuple[str, subprocess.Popen]] = []
    try:
        for name, args in specs:
            procs.append((name, _spawn_detached(args, name, env)))
        dyn = _spawn_detached([py, str(HERE / "web" / "dyn_server_v2.py")], "dyn_server", dyn_env)
        procs.append(("dyn_server", dyn))
        # Wait briefly for the HTTP server to come up.
        deadline = time.time() + 5.0
        ok = False
        while time.time() < deadline:
            if not pid_alive(dyn.pid):
                break
            try:
                s = socket.create_connection(("127.0.0.1", 8080), timeout=0.3)
                s.close()
                if pid_alive(dyn.pid):
                    ok = True
                    break
            except Exception:
                pass
            time.sleep(0.15)
        if not ok:
            raise RuntimeError("Server failed to start:\n" + _tail(LOGS / "dyn_server.out"))
        state = {
            "pid": dyn.pid,
            "pids": [p.pid for _, p in procs],
            "ip": ip,
            "url": url,
            "plain_url": plain,
            "started": time.time(),
        }
        _write_state(state)
        return state
    except Exception:
        for _, p in procs:
            _kill_pid(p.pid)
        raise


def _kill_pid(pid: int) -> None:
    if not pid or pid <= 0:
        return
    if IS_WIN:
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5)
        except Exception:
            pass
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception:
        pass


def _scan_our_servers() -> list[int]:
    """Find this kit's server processes by command line (fallback if state is lost)."""
    if IS_WIN:
        return []
    names = ("dyn_server_v2.py", "sni_server_8443.py", "tls12_server_8445.py",
             "raw_tls12_capture.py", "ecgcm_server.py", "tls_proxy_log.py")
    here = str(HERE)
    found: list[int] = []
    me = os.getpid()
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid == me:
                continue
            try:
                cmd = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\x00", b" ").decode(errors="replace")
            except Exception:
                continue
            if here in cmd and any(n in cmd for n in names):
                found.append(pid)
    except Exception:
        pass
    return found


def stop_servers() -> None:
    st = _state()
    pids = list(st.get("pids") or [])
    if not pids:
        try:
            old = int(PIDFILE.read_text().strip())
            if old > 0:
                pids = [old]
        except Exception:
            pass
    if not pids:
        pids = _scan_our_servers()
    for pid in pids:
        _kill_pid(pid)
    # give them a moment, then force
    deadline = time.time() + 2.0
    while time.time() < deadline and any(pid_alive(int(p)) for p in pids):
        time.sleep(0.1)
    if not IS_WIN:
        for p in pids:
            try:
                if pid_alive(int(p)):
                    os.kill(int(p), signal.SIGKILL)
            except Exception:
                pass
    try:
        STATE_FILE.unlink()
    except Exception:
        pass
    try:
        PIDFILE.unlink()
    except Exception:
        pass


def _print_urls(st: dict) -> None:
    ip = st.get("ip") or detect_ip()
    url = st.get("url") or f"http://{ip}:8080/reentry?force=1"
    plain = st.get("plain_url") or f"http://{ip}:8080/reentry"
    print("================================================================")
    print(" BB 9900 TLS 1.2 /reentry kit")
    print(" Phone + this computer must be on the same Wi-Fi/LAN.")
    print()
    print(" On the phone, open the BlackBerry Browser and go to:")
    print("   " + url)
    print()
    print(" If the page closes/reloads, open plain:")
    print("   " + plain)
    print(" (bookmark the plain URL for everyday use)")
    print("================================================================")


def run_foreground() -> int:
    try:
        st = start_servers(background=False)
    except Exception as e:
        print("ERROR:", e, file=sys.stderr)
        return 1
    _print_urls(st)
    print("Press Ctrl+C to stop.", flush=True)
    dyn_pid = int(st.get("pid", 0))
    try:
        while pid_alive(dyn_pid):
            time.sleep(0.4)
    except KeyboardInterrupt:
        pass
    finally:
        stop_servers()
    return 0


def main(argv: list[str]) -> int:
    cmd = argv[1] if len(argv) > 1 else "run"
    if cmd == "run":
        return run_foreground()
    if cmd == "start":
        try:
            st = start_servers(background=True)
        except Exception as e:
            print("ERROR:", e, file=sys.stderr)
            return 1
        _print_urls(st)
        return 0
    if cmd == "stop":
        stop_servers()
        print("Stopped /reentry kit (if it was running).")
        return 0
    if cmd == "status":
        alive, st = status()
        if alive:
            print("running pid=%s" % st.get("pid"))
            _print_urls(st)
            return 0
        print("not running")
        return 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
