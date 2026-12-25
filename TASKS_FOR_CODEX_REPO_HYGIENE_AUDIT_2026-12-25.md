# Repository hygiene audit (read-only documentation and file-organization review)

Please perform a **read-only** repository hygiene review. This is documentation and
file-organization work only. Do not modify, move, rename, or delete any file. Do not
run `git add`, `git commit`, `git push`, or any command that changes repository or
working-tree state. Do not access the network or any device.

## Safety boundaries

- Do not open, print, copy, or summarize the contents of private keys, credential
  files, password stores, raw device captures, firmware images, binary dumps, or
  generated snapshots. If you need to identify sensitive paths, report path/filename
  patterns only from directory listings and `git ls-files`.
- Limit inspection to Git metadata, tracked-file path lists, `.gitignore`, top-level
  documentation, and the existing `docs/ORGANIZATION.md`.
- Do not inspect or discuss unrelated personal files. Keep the report focused on
  repository organization and GitHub hygiene.

## Questions to answer in chat (no files written)

1. **Ignore coverage:** Which top-level local/scratch directories in this checkout
   are currently untracked and not matched by `.gitignore`? List the directory names
   and sizes only; recommend minimal ignore patterns that would prevent accidentally
   staging them.
2. **Tracked-file hygiene:** From `git ls-files`, identify path patterns that look
   like private keys, credentials, or unnecessary local artifacts kept in Git.
   Report only paths/categories and recommended action (keep, remove from tracking,
   move to local storage). Do not print file contents.
3. **Branch state:** Describe the current local/remote branch relationship using
   `git branch -vv` and `git log --oneline --decorate --graph --all -20`. Recommend a
   safe branch cleanup / default-branch alignment procedure, without executing it.
4. **Review of `docs/ORGANIZATION.md`:** Check the proposed layout against the
   actual repo. Identify which existing paths are actively used by current project
   work and should be kept stable for now, and which moves are low-risk.
5. **Suggested phased plan:** Propose a small Phase 1 that avoids moving active
   directories (for example: backup, `.gitignore`, top-level README/STATUS/AGENTS
   pointers, branch alignment) and later phases for archiving task files and moving
   large local resources.
6. **Public-facing docs outline:** Draft a short outline for root `README.md`,
   `STATUS.md`, and `AGENTS.md` that links to existing `rules.md` and `docs/`
   without duplicating content.

Return the findings as a concise report in chat. Do not create or edit any file.
