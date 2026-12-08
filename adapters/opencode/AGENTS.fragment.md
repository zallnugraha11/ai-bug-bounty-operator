<!--
Managed block content. Kept deliberately short: the operator's own AGENTS.md
already states the authorization model, scope semantics, skill-loading discipline
and hard limits. Repeating them here would create a second source of truth that
can drift, so this block only adds what the packaging introduces.

Intentional non-duplication: authorization, autonomy and the hard limits stay in
the base instructions, not here.
-->

## Packaged components (bug-bounty-operator)

Installed by `install.sh`; update with `./update.sh` in the repository.

| Component | Path |
| --- | --- |
| Workflow (10 phases + gates) | `~/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md` |
| Scope semantics | `~/.bug-bounty-operator/core/bug-bounty/SCOPE-ENFORCEMENT.md` |
| Payload engine | `~/.bug-bounty-operator/core/bug-bounty/PAYLOAD-ENGINE.md` |
| Payload library | `~/.bug-bounty-operator/core/payload-library/` |
| Report standard | `~/.bug-bounty-operator/core/bug-bounty/REPORT-STANDARD.md` |
| Schemas and templates | `~/.bug-bounty-operator/core/bug-bounty/{schemas,templates}/` |
| Scope gate | `~/.bug-bounty-operator/core/scripts/scope-check.py` |

```bash
python3 ~/.bug-bounty-operator/core/scripts/scope-check.py <program-dir> <target> --json
```

## Attack path analysis

Run attack-path analysis only when at least one finding is `confirmed`. Every
chain carries one status: `CANDIDATE`, `FEASIBLE`, `CONFIRMED`, `REJECTED`, or
`NEEDS-INFO`. Never force a chain to reach a higher severity, and never sum the
individual CVSS scores of a chain's steps into a combined rating.

## Enforcement boundary

Permission rules are guardrails inside the agent runtime, not an OS-level
sandbox. Do not describe them as guaranteeing isolation.
