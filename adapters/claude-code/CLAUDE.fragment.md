# Bug Bounty Operator — Project Instructions

This project is an authorized bug bounty engagement workspace.

## Authorization

- The written program policy in `scope/policy.md` is the source of truth. A
  program URL is not authorization.
- Run the fail-closed scope gate before any active request:

  ```bash
  python3 ~/.bug-bounty-operator/core/scripts/scope-check.py <program-dir> <target> --json
  ```

  Proceed only on exit code `0`. Out-of-scope rules override in-scope rules.

## Autonomy

Work autonomously once scope is validated. Stop only at a real gate: ambiguous
policy, out-of-scope asset, prohibited technique, missing test account,
destructive impact, rate-limit risk, or unsanitizable evidence.

## Workflow

Follow `~/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md` (10 phases, each with a
gate). Use the subagents in `~/.claude/agents/` for program intelligence, recon,
web security, API security, attack path, validation, and reporting.

Attack path analysis runs only after a finding is confirmed. Never force a chain.

## Hard limits

No DoS, destructive testing, data dumping, production modification, shell
acquisition, persistence, brute force, social engineering, or out-of-scope
testing. Reports are drafts only; nothing is submitted automatically.
