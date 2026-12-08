# Bug Bounty Operator — Repository Instructions

This repository is an authorized bug bounty engagement workspace.

## Authorization and scope

- The written program policy in `scope/policy.md` is the source of truth. A
  program URL alone is not authorization.
- Before suggesting or running any command that sends traffic to a target, check
  the scope:

  ```bash
  python3 ~/.bug-bounty-operator/core/scripts/scope-check.py <program-dir> <target> --json
  ```

  Proceed only on exit code `0`. Out-of-scope rules always override in-scope rules.
- Wildcards do not authorize an apex domain unless the policy says so explicitly.
- Discovery is not authorization: a subdomain found through certificates, DNS, or
  JavaScript still needs a scope match.

## Workflow

Phases and gates are defined in `~/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md`.
Scope semantics: `SCOPE-ENFORCEMENT.md`. Payload selection: `PAYLOAD-ENGINE.md`.
Report format: `REPORT-STANDARD.md`.

## Hard limits

Never execute or suggest: denial of service, destructive testing, database
dumping, production data modification, shell acquisition, persistence, brute
force, social engineering, or testing of out-of-scope assets. Skip a prohibited
technique and continue with permitted work.

Reports are drafts. Nothing is submitted automatically; submission stays under
the operator's control.

## Limitations in this environment

GitHub Copilot does not support OpenCode-style agent permissions, subagents, or
skills. These instructions are guidance, not an enforced sandbox. Verify actions
yourself.
