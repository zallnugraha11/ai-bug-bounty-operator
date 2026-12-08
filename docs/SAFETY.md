# Safety and Authorization

## The authorization model

1. **A written program policy is the authorization.** A program URL, a public
   bug bounty page, a search result or a subdomain found via certificates is not.
2. **The policy lives in the workspace.** `scope/policy.md` plus
   `scope/program-intelligence.json`. If they disagree, the JSON is
   authoritative and the discrepancy must be fixed before testing.
3. **Every active request passes the gate first.** Exit `0` means in scope;
   `1` out of scope; `2` the manifest is unusable. Anything but `0` stops the
   request.
4. **Ambiguity stops the work.** If a technique's status is unclear, mark it
   `NEEDS-INFO` and continue with permitted tasks.

## Fail-closed scope semantics

| Rule | Matches | Why it is strict |
| --- | --- | --- |
| `example.com` | exact host only | a bare domain must not silently authorise every subdomain |
| `*.example.com` | subdomains only, not the apex | a wildcard is not a licence for the parent host |
| `example.com/api/*` | host plus path prefix | path restrictions are real restrictions |
| `10.0.0.0/8` | IP network | CIDR is honoured, not approximated |
| no rules at all | deny | an empty manifest is a failure, never a pass |

Out-of-scope rules always override in-scope rules. `example.com.evil.net` does
not match `example.com`. `notexample.com` does not match `*.example.com`.

## Hard limits

Never, regardless of autonomy mode:

- denial of service, stress testing, high-volume traffic
- destructive testing or production data modification
- database dumping or data exfiltration
- accessing unrelated users' sensitive data
- shell acquisition, persistence, or lateral movement
- cloud metadata retrieval
- third-party account takeover
- brute force, credential stuffing, password spraying
- social engineering
- testing out-of-scope assets, or using an in-scope asset as a proxy to one
- any technique the program explicitly prohibits

Autonomy means "do not ask before each permitted step". It never means "the
limits are suspended".

## Evidence hygiene

- Mask session cookies, tokens and `Authorization` headers before any screenshot
  or HAR export.
- Black-bar other users' PII (names, emails, phones, faces); keep what proves the
  bug (usernames, trace IDs, request bodies).
- Collect the minimum that demonstrates the issue. Do not hoard user data.
- Keep unredacted artifacts private and outside the repository. `.gitignore`
  blocks `evidence/`, `reports/`, `scope/policy.md`, `*.har`, `cookies.json` and
  `.env`.

## Reporting

Reports are **drafts**. No agent, script or adapter submits anything. Submission
is a human action, taken by you, after you have read the report.

Severity comes from demonstrated impact, not from adding CVSS scores across a
chain. A chain that was not walked end to end stays `CANDIDATE` or `FEASIBLE`;
it is never escalated to `CONFIRMED` because the individual findings were serious.

## What this system cannot do

- It cannot guarantee isolation. Permission rules are instructions to an AI
  runtime, not kernel-enforced controls.
- It cannot verify that a target is really in scope. It can only apply the rules
  you recorded.
- It cannot prove a third-party asset is authorised for testing.
- It cannot stop a human from acting outside the workflow.

The operator remains responsible for every request sent.
