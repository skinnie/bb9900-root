#!/usr/bin/env python3
"""Profile-aware watcher for Claude Code terminal sessions (1098 / M2).

Monitors the selected Claude Code session's status/transcript and its deliverable
files. When it transitions to idle after new activity (or deliverables change
while idle), sends a review prompt to the local OpenCode Main session via its
HTTP API.

Usage:
  python3 watch_claude.py --profile 1098 --dry-run
  python3 watch_claude.py --profile m2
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
OPENCODE = "/home/skinnie/.opencode/bin/opencode"
DEFAULT_OPENCODE_SID = "ses_d6fd269b2ffeKKL6UAxEtL6EHJ"
POLL_SECONDS = 5.0
COOLDOWN_SECONDS = 20.0

PROFILES = {
    "1098": {
        "match_names": ("1098", "M1_PROFILE"),
        "prefer_pid": 32572,
        "deliverable_globs": [
            "astra_out_js/CLAUDE_1098_M1_PROFILE_V*.md",
            "astra_out_js/CLAUDE_1098_V*_STATUS.md",
            "astra_out_js/tls1098_m1_patch_table_v*.json",
            "astra_out_js/claude_1098/*",
        ],
        "task_file": "TASKS_FOR_CLAUDE_1098_M1_PROFILE_V9_2026-12-25.md",
        "status_file": "astra_out_js/CLAUDE_1098_V9_STATUS.md",
    },
    "m2": {
        "match_names": ("M2", "GCM-342", "GCM342"),
        "prefer_pid": 32233,
        "deliverable_globs": [
            "astra_out_js/CLAUDE_M2_GCM_342_DESIGN.md",
            "astra_out_js/CLAUDE_M2_GCM_342_PATCH_TABLE.json",
            "astra_out_js/CLAUDE_M2_*_V4.md",
            "astra_out_js/CLAUDE_M2_V4_STATUS.md",
            "astra_out_js/claude_m2/*",
        ],
        "task_file": "TASKS_FOR_CLAUDE_M2_GCM_342_SPLICE_V4_2026-12-25.md",
        "status_file": "astra_out_js/CLAUDE_M2_V4_STATUS.md",
    },
    "audit": {
        "match_names": ("Claude 3 audit", "CLAUDE_3_AUDIT", "AUDIT_CURRENT"),
        "prefer_pid": 212263,
        "deliverable_globs": [
            "astra_out_js/CLAUDE_AUDIT_CURRENT_BYTECODE_2026-12-26.md",
            "astra_out_js/claude_audit/*",
        ],
        "task_file": "TASKS_FOR_CLAUDE_3_AUDIT_2026-12-26.md",
        "status_file": "astra_out_js/CLAUDE_AUDIT_CURRENT_BYTECODE_2026-12-26.md",
    },
    "re4": {
        "match_names": ("PHASE3_RE", "Claude 4", "PHASE3 RE"),
        "prefer_pid": 212525,
        "deliverable_globs": [
            "astra_out_js/CLAUDE_1098_PHASE3_RE_2026-12-26.md",
            "astra_out_js/claude_1098_re4/*",
        ],
        "task_file": "TASKS_FOR_CLAUDE_4_PHASE3_RE_2026-12-26.md",
        "status_file": "astra_out_js/CLAUDE_1098_PHASE3_RE_2026-12-26.md",
    },
}


def log(profile, msg):
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    # stdout is redirected to /tmp/opencode/watchers/watch_<profile>.log by the daemon launcher
    print(f"[{ts}] [{profile}] {msg}", flush=True)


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


def resolve_claude_session(cfg):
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
        lname = name.lower()
        is_match = any(k.lower() in lname for k in cfg["match_names"])
        score = (
            2 if is_match else 0,
            1 if int(pid) == int(cfg["prefer_pid"]) else 0,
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
    }


def deliverables_signature(cfg):
    seen = {}
    for pat in cfg["deliverable_globs"]:
        for p in glob.glob(str(REPO / pat)):
            try:
                if os.path.isdir(p) or "__pycache__" in p or p.endswith(".pyc"):
                    continue
                st = os.stat(p)
                seen[str(p)] = (st.st_mtime_ns, st.st_size)
            except OSError:
                pass
    blob = json.dumps(seen, sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest(), seen


def transcript_signature(path):
    try:
        st = os.stat(path)
        # Avoid false alarms from mtime-only touches (Claude Code touches transcripts
        # hourly). Hash the tail so only real appended content counts as new.
        with open(path, "rb") as f:
            f.seek(max(0, st.st_size - 8192))
            tail = hashlib.sha256(f.read()).hexdigest()[:16]
        return f"{st.st_size}:{tail}", st.st_size, st.st_mtime
    except OSError:
        return "", 0, 0


def send_opencode_prompt(profile, sid, text):
    payload = json.dumps({"text": text})
    cmd = [OPENCODE, "api", "post", f"/api/session/{sid}/prompt", "--data", payload]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        ok = r.returncode == 0
        log(profile, f"notify sid={sid} ok={ok} rc={r.returncode} out={r.stdout[:300]!r} err={r.stderr[:300]!r}")
        return ok
    except Exception as e:
        log(profile, f"notify exception: {e!r}")
        return False


def snapshot(cfg):
    sess = resolve_claude_session(cfg)
    dsig, dfiles = deliverables_signature(cfg)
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
    ap.add_argument("--profile", required=True, choices=sorted(PROFILES))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--no-notify", action="store_true")
    ap.add_argument("--sid", default=os.environ.get("OPENCODE_SESSION_ID", DEFAULT_OPENCODE_SID))
    args = ap.parse_args()
    cfg = PROFILES[args.profile]
    profile = args.profile
    WORKDIR.mkdir(parents=True, exist_ok=True)
    state_path = WORKDIR / f"state_{profile}.json"

    snap = snapshot(cfg)
    if args.dry_run:
        print(json.dumps(snap, indent=2, default=str))
        return 0

    state = read_json(state_path, {}) or {}
    if "snap" not in state:
        state = {"snap": snap, "last_notify": 0.0, "started": time.time()}
        state_path.write_text(json.dumps(state, ensure_ascii=False, indent=1, default=str))
        log(profile, f"baseline status={snap['status']} pid={snap['pid']} sid={snap['sessionId']} name={snap['name']!r}")

    if args.once:
        return 0

    while True:
        try:
            snap = snapshot(cfg)
            prev = state.get("snap") or {}
            status = snap["status"]
            prev_status = prev.get("status")
            ready = status in ("idle", "shell")
            prev_ready = prev_status in ("idle", "shell")
            last_notify = float(state.get("last_notify", 0.0))
            event_reasons = []

            if ready and prev_status == "busy":
                event_reasons.append(f"busy->{status}")
            if (
                ready
                and snap["sessionId"] == prev.get("sessionId")
                and snap["transcript_sig"]
                and snap["transcript_sig"] != prev.get("transcript_sig")
                and prev_ready
                and time.time() - last_notify > COOLDOWN_SECONDS
            ):
                event_reasons.append("transcript_new_while_ready")
            if (
                ready
                and snap["deliverables_sig"] != prev.get("deliverables_sig")
                and time.time() - last_notify > COOLDOWN_SECONDS
            ):
                event_reasons.append("deliverables_changed_while_ready")
            if status == "missing" and prev_status not in ("missing", None):
                event_reasons.append("session_missing")

            if event_reasons and ready and not args.no_notify:
                if time.time() - last_notify >= COOLDOWN_SECONDS:
                    changed = changed_deliverables(prev.get("deliverables_files", {}), snap["deliverables_files"])
                    detail = ", ".join(event_reasons)
                    files_txt = ", ".join(os.path.basename(p) for p in changed[:8]) or "none"
                    prompt = (
                        f"[{profile} watcher] {profile} Claude session {snap['sessionId']} "
                        f"(pid {snap['pid']}) is idle; event={detail}; changed deliverables={files_txt}. "
                        f"Review the new {profile} output/deliverables, validate/commit if appropriate, "
                        f"and append the next MAIN UPDATE/directive to {cfg['task_file']} for Claude's "
                        f"file watcher (or stop if the night loop is done). Status file: {cfg['status_file']}."
                    )
                    if send_opencode_prompt(profile, args.sid, prompt):
                        state["last_notify"] = time.time()
                        log(profile, f"EVENT {detail} changed={changed[:8]}")
            state["snap"] = snap
            state_path.write_text(json.dumps(state, ensure_ascii=False, indent=1, default=str))
        except Exception as e:
            log(profile, f"watcher loop error: {e!r}")
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    sys.exit(main())
