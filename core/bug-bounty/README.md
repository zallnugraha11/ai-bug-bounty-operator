# OpenCode Bug Bounty Operator — Configuration Bundle

This directory contains the operating documentation for the autonomous HackerOne
bug bounty operator. It is intentionally file-based: OpenCode agents, skills, and
CLI helpers, with no separate dashboard or backend.

## Quick start

```bash
cd ~/Documents/hackerone
opencode --agent bug-bounty-operator
```

Then provide a HackerOne program URL:

```text
Run the full authorized workflow for https://hackerone.com/<program-handle>
```

## Components

| Component | Location |
| --- | --- |
| Primary orchestrator | `~/.config/opencode/agents/bug-bounty-operator.md` |
| Specialists | `~/.config/opencode/agents/{program-intelligence,recon,web-security,api-security,attack-path,validation,report-writer}.md` |
| Global instructions | `~/.config/opencode/AGENTS.md` |
| Existing security skills | `~/.config/opencode/skills/` (unchanged) |
| Payload library | `~/.config/opencode/payload-library/` |
| Schemas and templates | `~/.config/opencode/bug-bounty/` |
| Program workspaces | `~/Documents/hackerone/<program-slug>/` |
| Scope gate | `~/.bug-bounty-operator/core/scripts/scope-check.py` |
| Workspace scaffolder | `~/.bug-bounty-operator/core/scripts/new-program.sh` |
| CVSS calculator | `~/.bug-bounty-operator/core/scripts/cvss.py` |
| Setup validator | `~/.bug-bounty-operator/core/scripts/validate-setup.py` |

## Safety model

- The written program policy is the source of truth.
- A program URL alone is not authorization.
- Every active target must pass the fail-closed scope gate.
- Out-of-scope rules override in-scope rules.
- No destructive testing, data dumping, shell execution, malware, DoS, or social engineering.
- Reports are drafts only; nothing is submitted automatically.
- Evidence is sanitized before it leaves the workspace.

## Validation

```bash
~/.bug-bounty-operator/core/scripts/validate-setup.py
```

This checks agent frontmatter, skill integrity against the pre-change checksum
baseline, payload-library structure, schemas, templates, workspace layout, and
runtime discovery through `opencode debug agents`.

## Documentation index

- `WORKFLOW.md` — phase-by-phase orchestration and handoffs.
- `SCOPE-ENFORCEMENT.md` — strict scope semantics and the scope gate.
- `TOOLING.md` — available tools, gaps, rate limits, and safe usage.
- `PAYLOAD-ENGINE.md` — context-aware payload selection and validation.
- `REPORT-STANDARD.md` — HackerOne report format and quality gate.
