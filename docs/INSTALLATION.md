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
| `--workspace PATH` | Program workspace root (default `<home>/Documents/hunt/hackerone`) |
| `--home PATH` | Install into a different HOME — used by the test suite |
| `--dry-run` | Print every action, change nothing |
| `--force` | Reinstall even when content is identical |
| `--no-hexstrike` | Do not reference the HexStrike MCP server |
| `--install-deps` | Attempt to install missing system dependencies (opt-in) |
| `--skip PATH` | Never overwrite PATH (used internally by `update.sh`) |
| `--no-workspace` | Leave the program workspace completely untouched |

## What gets written where

| Path | Content | Overwrite policy |
| --- | --- | --- |
| `~/.bug-bounty-operator/core/` | shared core: docs, payloads, scripts | replaced on update |
| `~/.bug-bounty-operator/manifest.tsv` | installed files + sha256 | rebuilt each run |
| `~/.bug-bounty-operator/backups/` | timestamped copies before any overwrite | never deleted automatically |
| `~/.config/opencode/agents/*.md` | 8 agents | backed up, then replaced |
| `~/.config/opencode/skills/` | 10 preserved skills | **never overwritten** |
| `~/.config/opencode/AGENTS.md` | managed block between HTML markers | only the block is replaced |
| `~/.config/opencode/opencode.jsonc` | your MCP config | **never modified** — only inspected |
| `~/.claude/agents/*.md` | generated Claude Code subagents | backed up, then replaced |
| `~/.claude/skills/<name>/SKILL.md` | skills in Claude Code layout | existing directories kept |
| `<workspace>/CLAUDE.md` | managed block | only the block is replaced |
| `<workspace>/.mcp.json` | HexStrike MCP entry | only if absent |
| `<workspace>/.github/copilot-instructions.md` | Copilot guidance | backed up, then replaced |
| `<workspace>/bin/` and `<workspace>/_template/` | helper commands and skeleton | only when absent |

With `--no-workspace`, nothing under the workspace is created or changed — no
`bin/`, no `_template/`. The helper scripts are still installed in the shared
core, so call them from there instead:

```bash
python3 ~/.bug-bounty-operator/core/scripts/scope-check.py <program-dir> <target> --json
~/.bug-bounty-operator/core/scripts/new-program.sh <program-slug>
```

Use it when the workspace holds real engagement data you do not want an
installer to touch. Without the flag, `bin/` and `_template/` are scaffolded
(only when absent, never overwritten).

The installer refuses to run if `--workspace` points outside the selected home.
That guard exists because a leaked workspace path would write into (and on
uninstall delete from) a real engagement directory.

## Verifying an install

```bash
./doctor.sh --scope-tests
```

Doctor is read-only. It checks repository integrity, agent and skill
frontmatter, payload classes, script syntax, the scope suite, manifest
consistency, managed-block counts, adapter sync, runtime recognition,
MCP reachability and optional recon tooling, then returns
`HEALTHY` or `NEEDS ATTENTION`.

## Updating

```bash
./update.sh
```

1. Fast-forwards the checkout (refuses on divergence; never force-pulls).
2. Backs up every managed file.
3. Compares each file against its recorded hash. Files you edited are passed to
   the installer as `--skip` and reported, not overwritten.
4. Reinstalls everything else, rebuilding the manifest.
5. Prints a rollback command.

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

Destructive flags, both explicit: `--purge-backups`, `--remove-core`,
`--delete-workspace PATH` (must be inside the selected home).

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
