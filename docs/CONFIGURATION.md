# Configuration

## Paths

| Setting | Default | Override |
| --- | --- | --- |
| Shared core | `~/.bug-bounty-operator/core` | `install.sh --home` |
| Install manifest | `~/.bug-bounty-operator/manifest.tsv` | — |
| Backups | `~/.bug-bounty-operator/backups/<timestamp>/` | — |
| Program workspace | `~/Documents/hunt/hackerone` | `install.sh --workspace` |
| Workspace scaffolding | enabled | `install.sh --no-workspace` |
| OpenCode config | `~/.config/opencode` | `install.sh --home` |
| Claude Code config | `~/.claude` | `install.sh --home` |

The scope gate is the only component every agent is required to call:

```bash
python3 ~/.bug-bounty-operator/core/scripts/scope-check.py <program-dir> <target> --json
```

## Program workspace layout

```text
<program-slug>/
├── workspace.json
├── scope/            program-intelligence.json, in-scope.txt, out-of-scope.txt, policy.md
├── recon/            subdomains, live hosts, technologies, endpoints, summary
├── attack-surface/   attack-surface.md
├── testing/          hypotheses.md, execution-log.md, validation.md
├── findings/         candidates/*.json, attack-paths/*
├── evidence/         <finding-id>/{request,response,baseline}.http, notes.md, manifest.json
└── reports/          <finding-id>-hackerone.{md,json}, engagement-summary.md
```

Create one with:

```bash
~/.bug-bounty-operator/core/scripts/new-program.sh <program-slug>
```

Each program is isolated. Results from different programs are never mixed, and
the whole workspace tree is gitignored so engagement data cannot be committed.

## Program manifest

`scope/program-intelligence.json` is authoritative when it disagrees with the
text rules. Minimal shape:

```json
{
  "program": { "handle": "example", "url": "https://hackerone.com/example" },
  "scope": {
    "in_scope":  [ { "value": "*.example.com", "type": "domain" } ],
    "out_of_scope": [ { "value": "admin.example.com", "type": "domain" } ]
  },
  "techniques": { "prohibited": ["denial-of-service", "brute-force"] }
}
```

See `core/bug-bounty/schemas/program-intelligence.schema.json` for the full
schema. If a wildcard is meant to include the apex, record the apex separately:
`*.example.com` intentionally does not cover `example.com`.

## MCP

HexStrike is optional. The workflow degrades to native tools when it is absent.

- **OpenCode** — the installer only *inspects* your config; it never rewrites it.
  If HexStrike is missing, it prints the entry to add (see
  `adapters/opencode/opencode.jsonc.example`).
- **Claude Code** — `adapters/claude-code/mcp.hexstrike.json` is installed as
  `<workspace>/.mcp.json` only when no `mcpServers` entry exists.
- **Copilot** — no MCP wiring; the adapter documents the limitation.

Disable all MCP handling with `./install.sh --no-hexstrike`.

## Environment variables

No secrets are read from files this project installs. If your workflow needs
credentials (for example a HackerOne API token to read a policy), put them in
your shell environment, never in the repository:

```bash
export HACKERONE_API_TOKEN="$(pass show hackerone/api)"
```

`.gitignore` blocks `.env`, `auth.json`, `cookies.json`, session state, HAR files
and anything under a program's `evidence/`, `scope/` or `reports/` directories.

## Rate limits

Defaults are a ceiling, not a target: 2 requests/second per host, 5 concurrent
connections. A stricter program policy always wins. Never raise the rate to get
past a WAF or rate limiter — that converts a permitted test into a prohibited
one.

## Tuning the agents

Agent definitions live in `agents/`. Edit them there, then:

```bash
python3 -I tools/convert-agents.py agents adapters/claude-code/agents
./update.sh --no-pull
```

Editing the *installed* copy instead is fine too: `update.sh` records hashes and
will leave your edits alone, reporting them as `you edited: ...`.
