# Working Rules — Main ↔ User ↔ Claude/Codex

1. **Phone/browser instructions first, bold and yellow**
   - Whenever the user needs to do anything on the phone, the **very first thing** in the reply must be a bold yellow action line, before any technical explanation.
   - Use a visible yellow/bold banner, e.g.:
     `<span style="color:#FFD700"><b>🟡 CLICK ON PHONE NOW: http://192.168.1.75:8080/...</b></span>`
   - State the exact URL.
   - On tab/browser close, explicitly say whether to reopen the same URL or not.
   - Never bury phone instructions in the middle or end of a long technical message.

2. **Always optimize for speed and parallelism**
   - Constantly ask how to move faster using multiple Claude and Codex terminal sessions in parallel.
   - Keep phone-dependent steps and live staging on Main; offload offline audits, bytecode generation, validators, 1098 mapping, M2/GCM work, and documentation to parallel sessions.
   - Check `astra_out_js/AGENT_SYNC.md` and existing task files first to avoid duplicate work.

3. **Every offload is a full-path `.md` file**
   - Always create a standalone Markdown task file with an absolute path for Claude or Codex (normally under the repo root), e.g.:
     `/media/skinnie/05a64eef-3fdf-450f-aaf7-09748f80297c/bb9900hack/TASKS_FOR_CLAUDE_<TOPIC>_<DATE>.md`
   - Include: current state/ground truth, exact input files and paths, constraints (offline/read-only/no device), required deliverables and their full paths, and explicit note of what is blocked.
   - Never rely on chat-only instructions for an offload.

4. **Codex prompts must be super safe for Astra 6.3 safeguards**
   - Write Codex prompts so they cannot reasonably trip Astra 6.3 safeguards:
     - Frame tasks as **offline, read-only static analysis / layout extraction / validation / refactoring / tests / documentation**.
     - Explicitly state: **do not execute on device, do not modify live staging, do not write to the phone**.
     - Do not request exploit steps, kernel/privilege-escalation techniques, memory-corruption payloads, or device write instructions; ask only for offsets, byte/stack validation, patch tables, and offline checks.
     - Avoid dramatic/risky wording or unnecessary sensitive detail; keep it focused on code correctness and verification.

5. **Progress % and ETA every 4 hours**
   - At least every 4 hours (and at major milestones), report:
     - Overall % complete and % per workstream (342 M1, 342 M2/GCM, 1098 profile, app/integration).
     - ETA for the next concrete milestone and for the full goal, with caveats.
   - Keep the estimate honest and update it as blockers move.

6. **Keep GitHub updated**
   - Commit and push meaningful progress regularly (code, task files, results, docs) so the remote repo stays current and other Claude/Codex sessions can see it.
   - Before/after major milestones and before handing off work, check `git status`, commit with a clear message, and push when credentials/network allow.
   - Never commit private/sensitive material (e.g., generated keys, device secrets, `boldhttps.bin`).
