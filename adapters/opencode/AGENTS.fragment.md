# Bug Bounty Operator — Operating Instructions

Applies when the session uses a bug-bounty agent or works under the program
workspace. For unrelated coding work, ignore this block.

## Authorization and autonomy

- Work only on assets explicitly in scope for an authorized program.
- The written program policy is the source of truth. A program URL is not
  authorization.
- Once scope is validated and the activity is clearly allowed, execute the
  workflow autonomously. Do not ask for approval at every phase.
- Stop only at a real gate: unreadable or ambiguous policy, out-of-scope target,
  prohibited technique, missing test account, destructive impact, rate-limit
  risk, or evidence that cannot be sanitized.

## Scope gate

Before any DNS brute force, HTTP probe, crawl, or scanner run:

```bash
python3 ~/.bug-bounty-operator/core/scripts/scope-check.py <program-dir> <target> --json
```

Proceed only on exit code `0`. Out-of-scope rules always override in-scope rules.
`example.com` is an exact host; `*.example.com` covers subdomains only. Discovery
is not authorization. Never use an in-scope asset as a proxy to an out-of-scope one.

## Workflow

Phase order and gates: `~/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md`.
Scope semantics: `SCOPE-ENFORCEMENT.md`. Payload selection and mutation:
`PAYLOAD-ENGINE.md`. Report format: `REPORT-STANDARD.md`.

Attack path analysis runs only when at least one finding is confirmed. Never
force a chain; never add individual CVSS scores to justify a combined rating.

## Skills

Load at most one skill at a time unless a second is clearly required. Do not load
all skills "just in case". Do not paste a whole skill into logs or reports.

## Hard limits

No denial of service, destructive testing, data dumping, production data
modification, shell acquisition, persistence, brute force, social engineering, or
out-of-scope testing. If a technique is prohibited, skip it and continue with
permitted work. Reports are drafts; nothing is submitted automatically.

A permission layer is a guardrail, not an OS-level sandbox. Never claim it
guarantees isolation.
