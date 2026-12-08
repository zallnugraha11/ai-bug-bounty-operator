# Global Operating Instructions

These instructions apply when the session uses one of the bug-bounty agents or
works under `~/Documents/hunt/hackerone/`. For unrelated coding work, ignore this
section and follow the project's own instructions.

## Authorization and autonomy

- Work only on assets explicitly in scope for an authorized HackerOne program.
- The written program policy is the source of truth. A program URL is not
  authorization.
- Once scope is validated and the activity is clearly allowed, execute the
  workflow autonomously. Do not ask for approval at every phase.
- Stop only at a real gate: unreadable/ambiguous policy, out-of-scope target,
  prohibited technique, missing test account, destructive impact, rate-limit
  risk, or evidence that cannot be sanitized.

## Scope enforcement

- Before any active request, DNS brute force, HTTP probe, crawl, or scanner, run:

  ```bash
  python3 ~/Documents/hunt/hackerone/bin/scope-check.py <program-dir> <target> --json
  ```

- Proceed only on exit code `0`.
- Out-of-scope rules always override in-scope rules.
- `example.com` is an exact host. `*.example.com` covers subdomains only. If the
  policy means both, record both.
- Never use an in-scope asset as a proxy to reach an out-of-scope asset.
- Never test third-party infrastructure unless the policy explicitly includes it.
- Discovery is not authorization. A subdomain found via CT, JS, DNS, or search
  still needs a scope match.

## Coverage

- Cover both web application and API security when both surfaces exist.
- Do not force API tests on a web-only target or web tests on an API-only target;
  document the absence of a surface instead.
- Prioritize authentication, authorization/IDOR/BOLA, business logic, access
  control, and high-impact injection over cosmetic findings.

## Testing rules

- Passive recon before active testing.
- Targeted requests, not blind scanner sweeps.
- Default ceiling: 2 requests/second per host and 5 concurrent connections,
  unless the policy is stricter.
- One variable at a time; baseline first.
- Use researcher-controlled test accounts and test objects.
- Minimal proof: one object, one field, one marker.
- Do not run destructive methods, DoS, stress tests, high-volume brute force, or
  credential attacks.
- Do not dump databases, read secrets, write files through SQLi, execute shell
  commands, retrieve cloud metadata, or upload malware/webshells.
- Do not perform social engineering, phishing, physical intrusion, or wireless
  attacks.
- Do not access real user data beyond the minimum necessary and authorized proof.

## Evidence hygiene

- Sanitize cookies, `Set-Cookie`, `Authorization`, API keys, CSRF tokens, and
  session IDs before saving or sharing evidence.
- Mask third-party PII (names, emails, phones, addresses, avatars) that is not
  needed to prove the issue.
- Keep only the minimum request/response and screenshot material.
- Record SHA-256 hashes in `evidence/<finding-id>/manifest.json`.
- Never store plaintext credentials or live tokens in the workspace.
- Never attach an unsanitized HAR.

## Reporting

- Write HackerOne reports only for `confirmed` findings.
- Use the 14-section format and the CVSS calculator.
- Do not submit reports automatically, to HackerOne or anywhere else.
- Do not inflate severity or claim impact that was not demonstrated.
- Mark incomplete reports `DRAFT — NOT READY`.

## Skill efficiency

- Load only the skills mapped to the current agent and phase.
- The mapping is enforced by agent permissions; do not try to load denied skills.
- Load at most one skill at a time unless a second is clearly required.
- Do not load all ten security skills "just in case".
- Do not paste an entire skill into logs or reports.

## Token and context efficiency

- Read targeted files with `head`, `jq`, `grep`, or line ranges.
- Summarize large recon outputs; do not dump them into the conversation.
- Keep raw tool output in workspace files, not in chat.
- Reuse `scope/program-intelligence.json` and `attack-surface/attack-surface.md`
  instead of re-reading the whole policy every phase.
- Stop a subagent when its phase output exists; do not let it continue exploring
  without a hypothesis.

## Workspace discipline

- One directory per program: `~/Documents/hunt/hackerone/<program-slug>/`.
- Never mix results from different programs.
- Never overwrite previous results. Append logs; create timestamped finding IDs.
- Use the structure:
  `scope/`, `recon/`, `attack-surface/`, `testing/`, `evidence/`, `findings/`,
  `reports/`.
- Record every active command in `testing/execution-log.md` with UTC time,
  target, command, scope-check result, outcome, and evidence path.
- Store specs, raw outputs, and screenshots under the program directory, not in
  the global config directory.

## Tool usage

- Prefer installed native Kali tools.
- HexStrike is optional; use it only when it adds a capability. Do not modify its
  MCP configuration.
- If a tool is missing, use the documented fallback and record the limitation.
- Do not install tools without user approval.
- Do not change `opencode.json`, `opencode.jsonc`, or `opencode.json.bak` unless
  the user explicitly asks; preserve existing MCP entries.

## Agent routing

| Need | Agent |
| --- | --- |
| End-to-end orchestration | `bug-bounty-operator` |
| Program policy and scope | `program-intelligence` |
| Recon and attack surface discovery | `recon` |
| Web testing | `web-security` |
| API testing | `api-security` |
| Finding chaining | `attack-path` |
| Independent reproduction | `validation` |
| HackerOne draft | `report-writer` |

The orchestrator launches only the specialists needed by the observed surface.

## Stop conditions

Stop and report when:

- the policy cannot be read or is contradictory;
- a target fails the scope gate;
- the program prohibits the required activity;
- a test would be destructive or affect real users;
- authentication requires materials you do not have;
- a legal, privacy, or safety boundary is reached;
- the rate limit would be exceeded;
- evidence cannot be sanitized.

A rejected candidate or a documented negative result is a valid outcome. Never
fabricate a finding to keep the workflow moving.
