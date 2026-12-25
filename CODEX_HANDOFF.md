# Codex handoff — BB 9900 TLS 1.2 interop research

I own a legacy BlackBerry 9900 (released 2011, stock OS 7.1.0.342) and I'm
working to restore its ability to connect to modern HTTPS servers for personal
use and archival. The device's built-in TLS 1.2 code already works end-to-end
with one cipher suite (0x002F, AES128-SHA); I'm now extending it to also send
the Server Name Indication extension and negotiate cipher suite 0x003C so it
can reach modern SNI-only sites (GitHub, etc.).

The analysis/bytecode-authoring half of the work is being done by another
assistant that's offline (read-only) and can't touch the device. I need you
to handle the **live deployment and feedback loop** against the device, which
is on my LAN and already running a research harness I set up.

## Current state

- Working dir: `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack`
- Phone: `192.168.1.68`, boot #13, stable
- Host: `192.168.1.75`
- Four Python servers are already running on the host (do **not** restart
  unless I ask): `:8080` HTTP staging + `/b` beacon log, `:8443` SNI-only
  test server, `:8444` TLS capture, `:8445` TLS 1.2 echo
- The browser-side entry URL is `http://192.168.1.75:8080/reentry` (fallback
  `?force=1`)
- Full technical context is in `/media/skinnie/.../bb9900hack/contex.md`
- Shared coordination log: `/media/skinnie/.../bb9900hack/astra_out_js/AGENT_SYNC.md`

## What I need you to do

1. **Read** `contex.md` first — all constraints, boot-13 memory bases, and
   the hard "do not touch" list live there. Especially:
   - Never touch `/tmp/opencode/web/reentry.html`, `state.json`, `beacons.log`,
     `served.log`, `/tmp/opencode/tls12/capture.log`, `/tmp/opencode/tls12/server8445.log`,
     or any of the running HTTP/TLS servers, unless I explicitly ask.
   - Never propose touching device file paths like `/services/*`, `/media/*`
     on-device, `/dev/*`, or `/dev/graphics/driver` with non-zero offset.
   - Stay well below the 360-instruction scratch cap for any stage.

2. The analysis assistant has written a **read-only probe stage** to
   `/tmp/opencode/stage261_body_CLAUDE_DRAFT.js`. Review it and, if it looks
   reasonable, copy it to `/tmp/opencode/stage261_body.js` (don't rename, don't
   edit substance unless a trivial bug), and update the HTTP staging page
   `/tmp/opencode/web/reentry.html` so the phone fetches S261 instead of S260.
   The reentry page patches `.html` usually just need the stage filename/URL
   swapped — check how the existing S260 reference is wired.

3. Tell me (print to chat) the exact URL to tap on the phone. I'll tap it.

4. After a few seconds, read:
   - The last ~100 lines of the beacon log the staging server appends to
     (check `/tmp/opencode/web/dyn_server.py` for where it writes — likely
     `/tmp/opencode/web/beacons.log` or stdout; cat it read-only).
   - The last ~50 lines of `/tmp/opencode/tls12/capture.log` and
     `/tmp/opencode/tls12/server8445.log`.
   
   Paste all three back to me in a single reply, trimmed to the new entries
   from this run (ignore older noise). No analysis on your part — the other
   assistant is doing the interpretation.

5. **Don't improvise**. If anything is unclear, ask me before changing a
   running server, editing `reentry.html`, writing a new stage, or touching
   anything on the phone or in the no-touch list.

6. Snapshot `/tmp/opencode/` to the drive-backed copy at
   `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/opencode_snapshot_2026-12-24/`
   with `rsync -au /tmp/opencode/ <target>/` any time a new stage runs
   successfully. Preserves work across reboots.

## Deliverable per round

For each stage round I ask you to deploy, the final message should be:

```
Stage: S261 (or whatever)
Deployed to /tmp/opencode/stage261_body.js  [yes/no]
Reentry URL: http://192.168.1.75:8080/reentry
Beacons captured: <N> new lines
Capture log: <N> new lines
Server log: <N> new lines
---
<paste trimmed logs here>
```

No commentary on what the bytes "mean" — that's the analyst's job.

## If something's on fire

If a server died, the phone lost the handshake, or the staging page won't load:
tell me clearly in one sentence what's broken. Don't try to recover it
yourself unless I confirm the recovery step.

Thank you. Treat this as low-stakes research on hardware I own — the device
is a collector's item, I'm not shipping anything, and the "patches" are
in-memory only and gone on reboot.
