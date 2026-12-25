# BB9900 repository and local files

**Proposal for the existing drive.** Keep current paths working while people and
assistants are using them. Move files gradually, one directory at a time.

## What goes on GitHub?

| Material | Where it belongs |
| --- | --- |
| Original source code, app source, build instructions and tests | GitHub |
| Shareable project notes, decisions and common assistant rules | GitHub |
| BlackBerry firmware, installers, drivers and third-party archives | Local `resources/` |
| Extracted files, generated databases, scratch files and assistant snapshots | Local `workspace/` |
| Private keys, device identifiers, personal data and raw captures | Private local storage, outside the repository |

**Keep anything that took human effort to produce.** An extracted folder may
contain hand edits. A generated database may contain annotations. Preserve those
before treating the rest as replaceable. Keep downloaded originals too, since
old download sites can disappear.

## Proposed layout

```text
bb9900hack/
├── README.md       Public introduction
├── AGENTS.md       Shared working rules
├── STATUS.md       Current project state
├── docs/           Documentation and resource catalogue
├── src/            Maintained source code
├── apps/           Application projects
├── resources/      Local downloads, grouped by type
└── workspace/      Local extractions, generated files and snapshots

bb9900hack-backups/  Beside the checkout on the same drive
```

Before putting files in the two local directories, add `/resources/` and
`/workspace/` to [the root ignore file](../.gitignore). Ignore rules do not
remove files already tracked by Git. Check the staged file list before committing.

## Record downloads once

Use a row like this in a future `docs/RESOURCES.md` for each useful download.
Record the actual source if known, for example a specific page on bbivet.info.
Leave uncertain details marked unknown.

| Original filename | Version | Source URL | SHA-256 | Purpose |
| --- | --- | --- | --- | --- |
| `<filename>` | Version or unknown | Download page | `<checksum>` | Why we keep it |

## Before moving anything

1. Agree on shared assistant rules. Keep using existing paths until a move is approved.
2. Save Git history, including local branches, in a dated backup beside the checkout.
   Separately copy uncommitted edits, untracked work, unique ignored files and notes.
   Check linked worktrees and nested repositories for their own changes.
3. Keep both OpenCode directories. The December 2026 audit found ten files with
   different contents at matching paths, excluding Git metadata.
4. Briefly pause edits in the directory being moved. Copy any last changes, compare
   checksums and test restoring a file before relying on the backup.
5. Move one directory, update references and check that existing workflows still
   work before continuing. Leave anything of uncertain value in place.

A same-drive backup helps recover from accidental edits or deletion. A drive
failure can take both copies. Push only reviewed, shareable work when authorized.

## Rollout status — Phase 1 completed 2026-12-25

Low-risk Phase 1 items are done while active working paths stay untouched:

- Git backup bundle: `../bb9900hack-backups/bb9900hack-pre-cleanup-2026-12-25.bundle`
- `.gitignore` now excludes local scratch/staging mirrors (`opencode_work/`,
  `opencode_snapshot_*/`, `chevka_extract/`), future local `resources/` and
  `workspace/`, and private key files.
- Root docs added: `README.md`, `STATUS.md`, `AGENTS.md` (pointing to `rules.md`).
- Maintained TLS patch builders/staging templates copied to tracked `src/tls_patch/`.
- `test_ca/ca.key` removed from Git tracking (local file retained; treat as test-only).
- Active paths (`astra_out_js/`, `bbapps/`, root task files, `staging_web/`,
  `tls342/`, `tls12/`) remain in place until after M2/1098 milestones; later phases
  can archive tasks and move large local resources into `resources/` / `workspace/`.
