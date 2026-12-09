# Bug Bounty Operator

A portable, modular autonomous bug-bounty workflow for **authorized** programs,
packaged as a shared core plus native adapters for OpenCode, Claude Code, and
GitHub Copilot.

The operator takes one input — a program URL — and runs program intelligence,
scope validation, recon, attack-surface mapping, web and API analysis, hypothesis
testing, validation, severity scoring, vulnerability chaining, and report
drafting. It never submits a report for you.

```bash
git clone https://github.com/zallnugraha11/ai-bug-bounty-operator.git
cd bug-bounty-operator
./install.sh
./doctor.sh
```

## What this is (and is not)

| It is | It is not |
| --- | --- |
| A workflow, prompt, schema and packaging system | A scanner that finds bugs for you |
| Fail-closed scope enforcement before every active request | A guarantee that an action is safe |
| A context-aware payload *selection* discipline | A blind payload spraying tool |
| Draft report generation | Automatic submission to HackerOne |
| A guardrail layer inside the AI terminal | An OS-level sandbox |

The written program policy is the source of truth. A program URL is not
authorization. See [docs/SAFETY.md](docs/SAFETY.md).

## Repository layout

```text
bug-bounty-operator/
├── install.sh  update.sh  doctor.sh  uninstall.sh
├── agents/                 8 shared agent definitions (OpenCode format)
├── core/
│   ├── bug-bounty/         workflow, scope, tooling, payload engine, report standard
│   │   ├── schemas/        JSON schemas for findings, evidence, program intel
│   │   └── templates/      report, finding and manifest templates
│   ├── payload-library/    11 vulnerability classes + 6 engine notes
│   ├── scripts/            scope-check, cvss, new-program, validate-setup
│   ├── skills/             10 preserved security skills (never modified)
│   └── workspace-template/ per-program directory skeleton
├── adapters/
│   ├── opencode/           global instructions fragment, config example
│   ├── claude-code/        CLAUDE.md fragment, generated subagents, MCP config
│   └── github-copilot/     repository instructions
├── tools/                  agent/skill converters, secret scanner
├── docs/                   architecture, install, config, compatibility, safety
└── tests/                  scope, adapters, installer, updater, security, integration
```

The shared core holds every piece of logic. Adapters only translate it into each
terminal's native format, so a hunt runs under the same rules everywhere.

## Everyday use

```bash
# OpenCode
opencode --agent bug-bounty-operator
> Run the full authorized workflow for https://hackerone.com/<program-handle>

# …or for your own / client target (no HackerOne program involved).
# Give the target directly and confirm you own it / are written-authorized:
> Run the workflow for my direct target: app.example.com (wildcard *.example.com in scope, exclude admin.example.com)

# Claude Code (inside the program workspace)
claude
> Run the full authorized workflow for https://hackerone.com/<program-handle>
```

Helper commands, once installed:

```bash
~/.bug-bounty-operator/core/scripts/scope-check.py <program-dir> <target> --json
~/.bug-bounty-operator/core/scripts/new-program.sh <program-slug>
~/.bug-bounty-operator/core/scripts/cvss.py 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
~/.bug-bounty-operator/core/scripts/validate-setup.py
# Official HackerOne API (read-only; Program Intelligence only).
# One-time credential entry (run it yourself once, never via agent chat;
# stored outside the repo — in keychain/pass or a 0600 file in
# ~/.bug-bounty-operator/ — then every run finds them automatically):
~/.bug-bounty-operator/core/scripts/setup-hackerone-credentials.py
~/.bug-bounty-operator/core/scripts/hackerone-api.py fetch-program <handle> --program-dir <program-dir>
```

## Maintenance

```bash
./update.sh            # fast-forward, reinstall changed files, keep your edits
./doctor.sh --scope-tests
tests/run-all.sh
./uninstall.sh         # removes only what this project installed
./install.sh --no-workspace   # install without touching the workspace
```

`update.sh` detects files you edited by hand (recorded hashes) and leaves them
alone. Your edits, your workspace, backups and findings survive every command.

## Installation modes

The installer has two modes, recorded in the install manifest and honoured by
every later command:

| Mode | Command | Workspace |
| --- | --- | --- |
| workspace (default) | `./install.sh` | scaffolded (`bin/`, `_template/`, `CLAUDE.md`, `.mcp.json`, `.github/`) |
| no-workspace | `./install.sh --no-workspace` | never created, read or modified |

`update.sh`, `doctor.sh` and `uninstall.sh` read the mode from
`~/.bug-bounty-operator/manifest.tsv`. A no-workspace install is updated with
`--no-workspace` automatically; `doctor.sh` validates the shared-core helpers
instead of workspace scaffolding; and `uninstall.sh` removes a workspace file
only when the manifest proves this project installed it and you have not edited
it since. Switching modes is not implicit — install refuses it and points you at
uninstall-then-reinstall. See [docs/INSTALLATION.md](docs/INSTALLATION.md).

## Requirements

Required: `bash`, `python3` (3.9+, with PyYAML for the converters), `jq`, `git`,
`curl`. Optional: HexStrike MCP on `localhost:8888`, and any of subfinder,
httpx, nuclei, ffuf, sqlmap, nmap, katana, amass, dalfox, feroxbuster, arjun, gau.
Missing tools are reported by `doctor.sh`, never silently assumed.

## Compatibility

| Platform | Status |
| --- | --- |
| OpenCode | SUPPORTED AND TESTED |
| Claude Code | SUPPORTED BUT NOT TESTED (see [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md)) |
| GitHub Copilot | PARTIALLY SUPPORTED |

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — components, data flow, design decisions
- [docs/INSTALLATION.md](docs/INSTALLATION.md) — install, update, uninstall, both modes, troubleshooting
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md) — paths, environment, MCP, workspaces
- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — what each terminal can and cannot do
- [docs/SAFETY.md](docs/SAFETY.md) — authorization model and hard limits
- [docs/WORKFLOW.md](docs/WORKFLOW.md) — the 10-phase execution contract
- [docs/HACKERONE-API.md](docs/HACKERONE-API.md) — official HackerOne API integration (read-only)

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request to `main`, every push to
`main`, and manual dispatch. Five required jobs must pass:

| Job | Suite |
| --- | --- |
| A. Syntax and static checks | `tests/static/check_syntax.sh` + workflow YAML validation |
| B. Scope enforcement | `tests/scope/test_scope.py` |
| C. Installer and lifecycle | installer, updater, lifecycle and workspace-isolation suites |
| D. Adapters and integration | adapter, integration and docs suites |
| E. Secret scanning | `tests/security/test_secrets.py` + `tools/scan-secrets.py --all` |

CI uses `contents: read`, pins actions to commit SHAs, and never runs with
secrets on pull-request code. Every suite is reproducible locally with
`tests/run-all.sh`.


## License

MIT, plus an intended-use notice. Read [LICENSE](LICENSE) before using this on
any system.
