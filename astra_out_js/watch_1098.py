#!/usr/bin/env python3
"""Watch the 1098 Claude terminal/session and wake the OpenCode Main session.

Detects:
  - 1098 Claude session transitions busy -> idle (turn complete)
  - new transcript activity when idle
  - new/updated 1098 V9 deliverables under astra_out_js/

When a new event is detected and the 1098 session is idle, calls the local
OpenCode HTTP API to enroll a user prompt in Main's session. State is persisted
in /tmp/opencode/watchers/state_1098.json to avoid duplicate notifications.

Usage:
  python3 watch_1098.py --dry-run   # print current resolved state and exit
  python3 watch_1098.py             # run foreground poll loop (use nohup for daemon)
"""
import argparse
import datetime
import glob
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HOME = Path(os.path.expanduser("~"))
REPO = Path("/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack")
CLAUDE_SESSIONS = HOME / ".claude" / "sessions"
CLAUDE_PROJECTS = HOME / ".claude" / "projects"
WORKDIR = Path("/tmp/opencode/watchers")
STATE_PATH = WORKDIR / "state_1098.json"
LOG_PATH = WORKDIR / "watch_1098.log"
PID_PATH = WORKDIR / "watch_1098.pid"
OPENCODE = "/home/skinnie/.opencode/bin/opencode"
DEFAULT_OPENCODE_SID = "ses_d6fd269b2ffeKKL6UAxEtL6EHJ"
POLL_SECONDS = 5.0
COOLDOWN_SECONDS = 20.0


def log(msg):
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    try:
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(LOG_PATH, "a") as f:
            f.write(line + "\n")
    except Exception:
        pass


def read_json(path, default=None):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def proc_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


def resolve_claude_session():
    """Find the 1098 Claude Code session metadata + transcript."""
    best = None
    for p in sorted(glob.glob(str(CLAUDE_SESSIONS / "*.json"))):
        j = read_json(p)
        if not isinstance(j, dict):
            continue
        pid = j.get("pid")
        if not pid or not proc_alive(pid):
            continue
        try:
            cwd = os.readlink(f"/proc/{int(pid)}/cwd")
        except Exception:
            cwd = j.get("cwd", "")
        if cwd and os.path.realpath(cwd) != str(REPO):
            continue
        name = str(j.get("name", ""))
        is_1098 = ("1098" in name) or ("M1_PROFILE" in name)
        score = (
            2 if is_1098 else 0,
            1 if int(pid) == 32572 else 0,
            int(j.get("updatedAt", 0)),
        )
        if best is None or score > best[0]:
            best = (score, j, p)
    if not best:
        return None
    _, j, p = best
    sid = j.get("sessionId")
    proj = str(CLAUDE_PROJECTS / str(REPO).replace("/", "-") / f"{sid}.jsonl")
    return {
        "pid": j.get("pid"),
        "sessionId": sid,
        "name": j.get("name"),
        "status": j.get("status"),
        "updatedAt": j.get("updatedAt"),
        "session_path": p,
        "transcript": proj,
        "is_1098_name": "1098" in str(j.get("name", "")) or "M1_PROFILE" in str(j.get("name", "")),
    }


def deliverables_signature():
    patterns = [
        str(REPO / "astra_out_js" / "CLAUDE_1098_M1_PROFILE_V*.md"),
        str(REPO / "astra_out_js" / "CLAUDE_1098_V*_STATUS.md"),
        str(REPO / "astra_out_js" / "tls1098_m1_patch_table_v*.json"),
        str(REPO / "astra_out_js" / "claude_1098" / "*"),
    ]
    seen = {}
    for pat in patterns:
        for p in glob.glob(pat):
            try:
                if os.path.isdir(p):
                    continue
                st = os.stat(p)
                # skip __pycache__
                if "__pycache__" in p or p.endswith(".pyc"):
                    continue
                seen[str(p)] = (st.st_mtime_ns, st.st_size)
            except OSError:
                pass
    # exclude deliberately old/unchanged files? keep all; hashes compact
    blob = json.dumps(seen, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest(), seen


def transcript_signature(path):
    try:
        st = os.stat(path)
        return f"{st.st_size}:{st.st_mtime_ns}", st.st_size, st.st_mtime
    except OSError:
        return "", 0, 0


def send_opencode_prompt(sid, text):
    payload = json.dumps({"text": text})
    cmd = [OPENCODE, "api", "post", f"/api/session/{sid}/prompt", "--data", payload]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        ok = r.returncode == 0
        log(f"notify sid={sid} ok={ok} rc={r.returncode} out={r.stdout[:300]!r} err={r.stderr[:300]!r}")
        return ok
    except Exception as e:
        log(f"notify exception: {e!r}")
        return False


def snapshot(state):
    sess = resolve_claude_session()
    dsig, dfiles = deliverables_signature()
    if sess:
        tsig, tsize, tmtime = transcript_signature(sess["transcript"])
        status = sess.get("status")
        pid = sess.get("pid")
        sid = sess.get("sessionId")
        name = sess.get("name")
    else:
        tsig, tsize, tmtime = "", 0, 0
        status, pid, sid, name = "missing", None, None, ""
    return {
        "sess": sess,
        "status": status,
        "pid": pid,
        "sessionId": sid,
        "name": name,
        "transcript_sig": tsig,
        "transcript_size": tsize,
        "deliverables_sig": dsig,
        "deliverables_files": dfiles,
        "ts": time.time(),
    }


def changed_deliverables(old_files, new_files):
    out = []
    for p, sig in new_files.items():
        if old_files.get(p) != sig:
            out.append(p)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--no-notify", action="store_true")
    ap.add_argument("--sid", default=os.environ.get("OPENCODE_SESSION_ID", DEFAULT_OPENCODE_SID))
    args = ap.parse_args()

    WORKDIR.mkdir(parents=True, exist_ok=True)

    snap = snapshot(read_json(STATE_PATH, {}).get("snap") if read_json(STATE_PATH, {}) else None)
    if args.dry_run:
        print(json.dumps(snap, indent=2, default=str))
        return 0

    state = read_json(STATE_PATH, {}) or {}
    prev_snap = state.get("snap")
    last_notify = float(state.get("last_notify", 0))
    last_task_sig = state.get("last_task_sig", "")

    if prev_snap is None:
        state = {"snap": snap, "last_notify": 0.0, "started": time.time()}
        STATE_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=1, default=str))
        log(f"baseline status={snap['status']} pid={snap['pid']} sid={snap['sessionId']} name={snap['name']!r}")

    if args.once:
        return 0

    while True:
        try:
            snap = snapshot(state.get("snap"))
            prev = state.get("snap") or {}
            status = snap["status"]
            prev_status = prev.get("status")
            event_reasons = []

            if status == "idle" and prev_status == "busy":
                event_reasons.append("busy->idle")
            if (
                status == "idle"
                and snap["sessionId"] == prev.get("sessionId")
                and snap["transcript_sig"]
                and snap["transcript_sig"] != prev.get("transcript_sig")
                and prev_status == "idle"
                and time.time() - last_notify > COOLDOWN_SECONDS
            ):
                event_reasons.append("transcript_new_while_idle")
            if (
                status == "idle"
                and snap["deliverables_sig"] != prev.get("deliverables_sig")
                and time.time() - last_notify > COOLDOWN_SECONDS
            ):
                event_reasons.append("deliverables_changed_while_idle")
            if status == "missing" and prev_status not in ("missing", None):
                event_reasons.append("session_missing")

            if event_reasons and status == "idle" and not args.no_notify:
                if time.time() - last_notify >= COOLDOWN_SECONDS:
                    changed = changed_deliverables(prev.get("deliverables_files", {}), snap["deliverables_files"])
                    detail = ", ".join(event_reasons)
                    files_txt = ", ".join(os.path.basename(p) for p in changed[:8]) or "none"
                    prompt = (
                        f"[1098 watcher] 1098 Claude session {snap['sessionId']} (pid {snap['pid']}) is idle; "
                        f"event={detail}; changed V9 deliverables={files_txt}. "
                        "Review the new 1098 output/deliverables, validate/commit if appropriate, and append "
                        "the next MAIN UPDATE/directive to TASKS_FOR_CLAUDE_1098_M1_PROFILE_V9_2026-12-25.md "
                        "for Claude's file watcher (or stop if the night loop is done)."
                    )
                    if send_opencode_prompt(args.sid, prompt):
                        last_notify = time.time()
                        state["last_notify"] = last_notify
                        log(f"EVENT {detail} changed={changed[:8]}")
            state["snap"] = snap
            STATE_PATH.write_text(json.dumps(state, ensure_ascii=False, indent=1, default=str))
        except Exception as e:
            log(f"watcher loop error: {e!r}")
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
