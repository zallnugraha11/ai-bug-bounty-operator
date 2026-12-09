# Architecture

## Shape: shared core plus thin adapters

Every capability lives in `core/`. Adapters contain no logic of their own beyond
translation, because divergent copies of a workflow are how a hunt ends up
running under different rules depending on which terminal the operator opened.

```text
                    ┌──────────────────────────────┐
                    │        shared core           │
                    │  workflow · scope · payload  │
                    │  schemas · skills · scripts  │
                    └──────────────┬───────────────┘
                                   │  translated by
        ┌──────────────────────────┼──────────────────────────┐
        │                          │                          │
┌───────▼────────┐        ┌────────▼────────┐        ┌────────▼─────────┐
│    OpenCode    │        │   Claude Code   │        │  GitHub Copilot  │
│ agents (native)│        │ agents (gen.)   │        │ instructions     │
│ skills/perms   │        │ skills + tools  │        │ (guidance only)  │
│ MCP in config  │        │ MCP .mcp.json   │        │                  │
└────────────────┘        └─────────────────┘        └──────────────────┘
```

## Components

### `agents/` — 8 definitions

| Agent | Role | Depends on |
| --- | --- | --- |
| `bug-bounty-operator` | Orchestrator: owns the lifecycle, enforces gates, launches specialists | all |
| `program-intelligence` | Parses policy into a structured manifest | — |
| `recon` | Passive-first discovery; no exploitation | `domain-scoped-hunting`, `hunt-subdomain` |
| `web-security` | Web vulnerability hypotheses and tests | `hunt-business-logic`, `hunt-jwt-crypto`, `hunt-sqli` |
| `api-security` | REST/GraphQL/schema analysis, BOLA/BFLA, mass assignment | `hunt-api-misconfig`, `hunt-jwt-crypto`, `hunt-shadow-api` |
| `attack-path` | Chains confirmed findings behind a Chain Gate | `attack-path-builder` |
| `validation` | Independently confirms or rejects candidates | `evidence-hygiene` |
| `report-writer` | Drafts HackerOne reports; never submits | `evidence-hygiene` |

The orchestrator's Phase 7 launches `attack-path` **only** when at least one
finding is confirmed. Chaining is conditional by design: forcing a chain
manufactures severity that the evidence does not support.

### `core/bug-bounty/` — the contract

| Document | Purpose |
| --- | --- |
| `WORKFLOW.md` | 10 phases, each with an explicit gate and owner |
| `SCOPE-ENFORCEMENT.md` | Strict rule semantics; fail-closed behaviour |
| `TOOLING.md` | Verified tools, gaps, fallbacks, rate limits |
| `PAYLOAD-ENGINE.md` | Context → selection → mutation → WAF analysis → validation |
| `REPORT-STANDARD.md` | 14-section report format and quality gate |
| `schemas/` | Machine-checkable finding, evidence and program-intelligence shapes |
| `templates/` | Starting points for reports, findings and evidence manifests |

### `core/payload-library/` — 11 classes, 6 engine notes

Classes: xss, sqli, ssrf, lfi, rce, ssti, jwt, authentication, authorization,
api, file-upload. Notes: context-analysis, selection-matrix, mutation-engine,
waf-analysis, validation-standard, research-sources.

The engine is a decision procedure, not a list. Each payload carries metadata
(ID, category, context, generation reason, mutation, expected vs actual
behaviour, validation status, evidence reference, confidence, safety class) in
the states `CANDIDATE → TESTED → CONFIRMED | REJECTED | NEEDS-INFO`.

### `core/skills/` — 10 preserved skills

Copied into the repository byte-for-byte and verified by
`tests/integrity/skills.sha256`. Neither install nor update overwrites an
existing skill directory, so operator edits to a skill are never lost. A skill
that already exists is *preserved*, not reinstalled.

### `core/engine/` + `core/scripts/` — shared runtime

| Component | Contract |
| --- | --- |
| `engine/rate_budget.py` | Per-host/per-program budget, concurrency, dedupe, backoff, audit log |
| `engine/proof_validation.py` | Proof lifecycle gate with transparent confidence scoring |
| `engine/hypothesis_engine.py` | OBSERVE→UPDATE hypothesis board with prioritization |
| `scope-check.py` | Exit `0` in scope, `1` out of scope, `2` manifest error |
| `rate-budget.py` | Exit `0` allowed, `3` defer/deny, `4` policy error |
| `proof-validate.py` | Emits validation report; optional evidence capsule |
| `hypothesis-engine.py` | Manages `testing/hypothesis-board.json` |
| `new-program.sh` | Scaffolds a workspace, refuses to overwrite |
| `cvss.py` | CVSS v3.1 base score from a vector |
| `validate-setup.py` | Validates agents, skills, payloads, schemas, workspace |

### `tools/` — build-time only

| Tool | Purpose |
| --- | --- |
| `convert-agents.py` | OpenCode frontmatter → Claude Code `name/description/tools`; unexpressable deny rules become a documented appendix, never silently dropped |
| `convert-skills.py` | Validates and materialises skills as `<name>/SKILL.md` |
| `scan-secrets.py` | Pattern + entropy secret scan of staged or all files |

## Scope semantics

Deliberately strict, because loosening a scope gate is irreversible and silent:

| Rule | Matches |
| --- | --- |
| `example.com` | that exact host only |
| `*.example.com` | subdomains only, **not** the apex |
| `example.com/api/*` | host plus path prefix |
| `10.0.0.0/8` | IP network |

Out-of-scope rules always override in-scope rules. No rules at all is a failure,
not a pass. A malformed manifest is a failure. If the policy is ambiguous, the
correct action is to stop, not to guess.

## Design decisions worth knowing

1. **Fail closed.** The only false result the gate can produce is "allowed when
   it should not be", so every ambiguity resolves to deny.
2. **Preservation over cleanliness.** The installer never deletes a file it did
   not install, never overwrites a skill, and never rewrites an MCP config.
3. **Edits are detected by hash, not by guessing.** The manifest records the
   sha256 of each installed file; `update.sh` passes every modified file to the
   installer as `--skip`, so an update cannot silently revert operator work.
4. **Manifests describe reality.** Each run rewrites the manifest atomically and
   carries over entries for adapters it did not touch, so installing one adapter
   never orphans another's files.
5. **Honest adapters.** Where a platform cannot express a capability, the
   adapter says so in its own file and in `COMPATIBILITY.md`, rather than
   pretending parity.
6. **Mode is part of the install contract.** The manifest header records whether
   the installation is workspace or no-workspace. `update.sh`, `doctor.sh` and
   `uninstall.sh` read it rather than infer it from what happens to exist on
   disk, because "the directory is missing" is ambiguous — it can mean a
   no-workspace install, or a deleted workspace. A pre-mode manifest is migrated
   as workspace mode (the only mode it could have been); an unknown mode is
   refused rather than reinterpreted.
7. **The workspace is user-owned.** No lifecycle command deletes a workspace
   file it cannot prove it installed, and none deletes one the operator edited
   after install. `--delete-workspace` is the only path that removes engagement
   data, and it requires an explicit path inside the selected home.
