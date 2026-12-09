# Installation

## Quick start

```bash
git clone <your-private-repo-url> bug-bounty-operator
cd bug-bounty-operator
./install.sh
./doctor.sh --scope-tests
```

`install.sh` detects which AI terminals are present, asks which adapters to
install, then reports `PASS`/`WARN`/`FAIL` for every step.

Non-interactive:

```bash
./install.sh --platform all
./install.sh --platform opencode
./install.sh --platform claude-code,copilot
```

## Options

| Flag | Effect |
| --- | --- |
| `--platform LIST` | `opencode`, `claude-code`, `copilot`, `all`, or a comma-separated mix |
| `--workspace PATH` | Program workspace root (default `<home>/Documents/hackerone`) |
| `--home PATH` | Install into a different HOME — used by the test suite |
| `--dry-run` | Print every action, change nothing |
| `--force` | Reinstall even when content is identical |
| `--no-hexstrike` | Do not reference the HexStrike MCP server |
| `--install-deps` | Attempt to install missing system dependencies (opt-in) |
| `--skip PATH` | Never overwrite PATH (used internally by `update.sh`) |
| `--no-workspace` | Leave the program workspace completely untouched |

## Installation modes

An installation is in one of two modes. The mode is a property of the install,
not of the shell you happen to run from: `install.sh` records it in the manifest
header, and `update.sh`, `doctor.sh` and `uninstall.sh` read it back.

| Mode | Workspace | Shared core | Chosen by |
| --- | --- | --- | --- |
| **workspace** (default) | scaffolded: `bin/`, `_template/`, `CLAUDE.md`, `.mcp.json`, `.github/` | installed | `./install.sh` |
| **no-workspace** | never created, read or modified | installed (helpers stay here) | `./install.sh --no-workspace` |

The workspace root defaults to the neutral `~/Documents/hackerone` —
this is a public project, so the default never assumes a maintainer's
personal folder layout. Override it with `--workspace PATH` to put the
scaffold anywhere (inside your home). Existing installations keep the
workspace recorded in their manifest; `update.sh` never moves it. The
`<workspace>/bin/` copies are a workspace-mode convenience for the
Claude Code/Copilot adapters that live inside the workspace; the
canonical helper location is the shared core
(`~/.bug-bounty-operator/core/scripts/`), which every agent prompt now
references, so installs work identically with or without a workspace.

`--no-workspace` exists for operators whose workspace holds real engagement
data — recon output, evidence, policy copies, reports — that no packaging script
should touch. In that mode every workspace-scoped write is skipped, including the
Claude Code `CLAUDE.md` managed block, the project `.mcp.json` and the Copilot
`.github/copilot-instructions.md`. Those skips are reported as `WARN`, not
silently dropped, and the capability they carry (workflow, scope gate, payload
engine) remains installed in the shared core.

## What gets written where

| Path | Content | Overwrite policy |
| --- | --- | --- |
| `~/.bug-bounty-operator/core/` | shared core: docs, payloads, scripts | replaced on update |
| `~/.bug-bounty-operator/manifest.tsv` | install metadata + installed files and sha256 | rebuilt each run |
| `~/.bug-bounty-operator/backups/` | timestamped copies before any overwrite | never deleted automatically |
| `~/.config/opencode/agents/*.md` | 8 agents | backed up, then replaced |
| `~/.config/opencode/skills/` | 10 preserved skills | **never overwritten** |
| `~/.config/opencode/AGENTS.md` | managed block between HTML markers | only the block is replaced |
| `~/.config/opencode/opencode.jsonc` | your MCP config | **never modified** — only inspected |
| `~/.claude/agents/*.md` | generated Claude Code subagents | backed up, then replaced |
| `~/.claude/skills/<name>/SKILL.md` | skills in Claude Code layout | existing directories kept |
| `<workspace>/CLAUDE.md` | managed block | workspace mode only |
| `<workspace>/.mcp.json` | HexStrike MCP entry | workspace mode only, and only if absent |
| `<workspace>/.github/copilot-instructions.md` | Copilot guidance | workspace mode only |
| `<workspace>/bin/` and `<workspace>/_template/` | helper commands and skeleton | workspace mode only, and only when absent |

In no-workspace mode, nothing under the workspace is created or changed. The
helper scripts live in the shared core, so call them from there instead:

```bash
python3 ~/.bug-bounty-operator/core/scripts/scope-check.py <program-dir> <target> --json
~/.bug-bounty-operator/core/scripts/new-program.sh <program-slug>
```

The installer refuses to run if `--workspace` points outside the selected home.
That guard exists because a leaked workspace path would write into (and on
uninstall delete from) a real engagement directory.

## The manifest

`~/.bug-bounty-operator/manifest.tsv` is a tab-separated file with two kinds of
line:

- `# bbo_meta` rows record run-level facts: `schema`, `bbo_mode`, `bbo_version`,
  `installed_at`, `workspace`, `core_dir` and `platforms`.
- file rows record one managed path each: platform, kind (`file`, `block`,
  `preserved`, `local-edit`), absolute path, and the sha256 written at install
  time.

The manifest never records credentials, cookies, tokens or target-specific data.
Each install rewrites it atomically, carrying over entries for adapters that were
not part of the run, so reinstalling one adapter never orphans another.

A manifest written before mode tracking is migrated the first time you run
`install.sh` or `update.sh`: it is read as workspace mode (the only mode that
existed), the header is added, and the migration is reported. An unrecognised
mode value is refused, never guessed at, and the original manifest is left in
place.

## Verifying an install

```bash
./doctor.sh --scope-tests
```

Doctor is read-only. It reads the installation mode from the manifest and checks
accordingly:

| Mode | Checks |
| --- | --- |
| workspace | `_template/` directories and `bin/` helpers exist and are executable; the workspace root exists |
| no-workspace | no workspace artifacts were created (a `WARN` if any exist, since this project did not create them); the helper scripts are reachable in the shared core instead |

Both modes check repository integrity, agent and skill frontmatter, payload
classes, script syntax, the scope suite, manifest consistency, managed-block
counts, adapter sync, runtime recognition, MCP reachability and optional recon
tooling. Each finding is `PASS`, `WARN` or `FAIL`; the run ends `HEALTHY` or
`NEEDS ATTENTION` and exits non-zero on any `FAIL`. A genuine failure — a missing
shared-core helper, for example — stays a `FAIL` in either mode.

## Updating

```bash
./update.sh
```

1. Reads the installation mode from the manifest.
2. Fast-forwards the checkout (refuses on divergence; never force-pulls).
3. Backs up every managed file.
4. Compares each file against its recorded hash. Files you edited are passed to
   the installer as `--skip` and reported, not overwritten.
5. Reinstalls everything else in the same mode — a no-workspace install is
   updated with `--no-workspace` automatically, so an update cannot create
   workspace files.
6. Rebuilds the manifest, keeping the mode and the adapter set.
7. Prints a rollback command.

Useful flags: `--dry-run`, `--no-pull`, `--platform LIST`, `--home PATH`.

## Uninstalling

```bash
./uninstall.sh --dry-run     # see exactly what would go
./uninstall.sh
```

Removes only paths recorded in the manifest. Kept by default:

- your 10 skills (never installed by this project, so never removed)
- the shared core in `~/.bug-bounty-operator/core`
- backups
- your workspace, findings, evidence and reports
- your edits to `AGENTS.md` / `CLAUDE.md` (the managed block is noted, not cut)
- any workspace file recorded in the manifest that you edited after install
  (`KEEP ... edited since install`)

The workspace directory itself is never removed unless you pass
`--delete-workspace PATH`. Workspace files are removed only when the manifest
proves this project installed them; anything unrecorded is left alone.

Destructive flags, both explicit: `--purge-backups`, `--remove-core`,
`--delete-workspace PATH` (must be inside the selected home).

## Changing installation mode

Mode changes are not updates. A workspace-scoped install carries files a
no-workspace install must not have, and vice versa, so `install.sh` refuses to
switch modes implicitly:

```text
FAIL  this installation is in 'workspace' mode; refusing to switch to 'no-workspace' automatically.
```

The explicit path is:

```bash
./uninstall.sh                # removes what was installed; keeps your workspace
./install.sh --no-workspace   # reinstall in the mode you want
```

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `missing required dependencies` | no `jq`/`python3`/`git` | `./install.sh --install-deps`, or install manually |
| `skill conversion failed` | PyYAML missing | `pip install pyyaml` (or `python3-yaml` package) |
| `opencode did not list agent: X` | agent file unreadable or malformed frontmatter | run `opencode debug agents`, check the YAML block |
| `workspace ... is outside home` | `--workspace` typo, or `--home` test run | point it inside the selected home |
| `cannot fast-forward` | local commits in the checkout | commit or stash, then re-run `./update.sh` |
| `HexStrike configured but not responding` | server not running | start it on `localhost:8888`, or run with `--no-hexstrike` |
| `no install manifest` | repo cloned, installer never run | `./install.sh` |

## Running the tests

```bash
tests/run-all.sh
```

Every suite uses a temporary HOME and temporary git repositories. No test
contacts a real target or touches the live installation.

| Suite | What it proves |
| --- | --- |
| `tests/scope/test_scope.py` | host matching, wildcard vs apex, exclusions, suffix confusion, CIDR, fail-closed |
| `tests/integration/test_workflow.py` | workflow wiring, payload reachability, skill integrity |
| `tests/adapters/test_adapters.sh` | adapter conformance and cross-adapter consistency |
| `tests/installer/test_installer.sh` | install, idempotency, preservation, uninstall |
| `tests/installer/test_updater.sh` | update no-op, change delivery, customisation survival |
| `tests/lifecycle/test_lifecycle.sh` | both modes across install/update/doctor/uninstall, legacy manifest migration, adapter carry-over, mode-switch refusal |
| `tests/lifecycle/test_workspace_isolation.sh` | sentinel files survive every no-workspace operation byte-for-byte |
| `tests/security/test_secrets.py` | secret scanner and `.gitignore` policy |
| `tests/static/check_syntax.sh` | shell, Python and JSON syntax plus repository layout |

## CI

`.github/workflows/ci.yml` runs five jobs on pull requests to `main`, pushes to
`main`, and manual dispatch:

| Job | Runs |
| --- | --- |
| A. Static checks | `tests/static/check_syntax.sh`, plus YAML validation of the workflow itself |
| B. Scope enforcement | `tests/scope/test_scope.py` |
| C. Installer and lifecycle | installer, updater, lifecycle and workspace-isolation suites |
| D. Adapters and integration | adapter, integration and docs suites |
| E. Secret scanning | `tests/security/test_secrets.py` |

Each job prints the suite name, its full output, and the command to reproduce the
failure locally. A failing or skipped required suite fails the job; nothing is
swallowed with `|| true`. Workflows run with `contents: read` and third-party
actions pinned to commit SHAs.
