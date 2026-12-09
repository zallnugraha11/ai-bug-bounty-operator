# Configuration

## Paths

| Setting | Default | Override |
| --- | --- | --- |
| Shared core | `~/.bug-bounty-operator/core` | `install.sh --home` |
| Install manifest | `~/.bug-bounty-operator/manifest.tsv` | — |
| Backups | `~/.bug-bounty-operator/backups/<timestamp>/` | — |
| Program workspace | `~/Documents/hackerone` | `install.sh --workspace` |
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

For a **direct target** (your own asset or a written-authorized engagement —
not a HackerOne program), skip the policy hunt and declare the scope
yourself; this scaffolds the workspace and writes a validated manifest:

```bash
~/.bug-bounty-operator/core/scripts/new-target.py \
  --target app.example.com --target '*.example.com' \
  --exclude admin.example.com --i-confirm-authorized
```

`--i-confirm-authorized` is required: only declare targets you own or are
written-authorized to test. Rules keep strict semantics (`app.example.com`
is the exact host only, `*.example.com` subdomains only), conservative
testing defaults apply, and the normal agent flow + scope gate work
unchanged. Or simply give the orchestrator the target instead of a
HackerOne URL and confirm authorization when asked.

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

No secrets are read from files this project installs or from the repository.
For the official HackerOne API integration (read-only; see
[HACKERONE-API.md](HACKERONE-API.md)), enter credentials **once** with the
bundled setup script — run it yourself in your own terminal, never through
an agent chat:

```bash
python3 ~/.bug-bounty-operator/core/scripts/setup-hackerone-credentials.py
```

It stores them in your OS keychain (`secret-tool`), your `pass` store, or a
`0600` file at `~/.bug-bounty-operator/hackerone-credentials.env` — always
outside the repo/workspace — and every later agent run picks them up
automatically. Environment variables still work and take precedence when set:

```bash
export H1_USERNAME="<your HackerOne username>"
export H1_API_TOKEN="$(pass show hackerone/api)"
```

Legacy aliases `HACKERONE_API_USERNAME` / `HACKERONE_API_TOKEN` still work.
Only the Program Intelligence phase uses them (via
`core/scripts/hackerone-api.py`); other agents consume the normalized
`scope/` snapshot and never see credentials. `BBO_SCOPE_MAX_AGE_HOURS`
optionally overrides how old an API-derived scope snapshot may be before
`scope-check.py` fails closed (default: the manifest's
`snapshot_ttl_hours`, else 24h).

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
