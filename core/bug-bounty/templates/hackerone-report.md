# [Title]

## Summary

[2-4 sentences: what is broken, where, who can exploit it, and the demonstrated impact.]

## Affected Asset

- Asset: [exact in-scope asset]
- Endpoint: [path]
- Method: [HTTP method]

## Vulnerability Type

- Class: [e.g. IDOR / BOLA / SQL Injection / Stored XSS]
- CWE: [CWE-xxx, or "tentative"]

## Severity

[Critical | High | Medium | Low | None]

## CVSS Vector

- Vector: `CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_`
- Base score: [0.0-10.0]
- Metric rationale:
  - AV: [...]
  - AC: [...]
  - PR: [...]
  - UI: [...]
  - S: [...]
  - C: [...]
  - I: [...]
  - A: [...]

## Description

[Component, trust boundary, root cause. Separate observed facts from inference.]

## Preconditions

- [Account type / role / authentication / feature flag / user interaction]

## Steps to Reproduce

1. [Step]
2.
3.

## Expected Behavior

[What should have happened.]

## Actual Behavior

[What happened, including status codes and the relevant response fragment.]

## Security Impact

[Who can do what, to whose data, with what business consequence. For a chain, explain each step and why it is necessary.]

## Evidence

- Manifest: `evidence/<finding-id>/manifest.json`
- `request.http` — [what it proves]
- `response.http` — [what it proves]
- `baseline.http` — [control]
- Redaction: cookies, tokens, and PII removed.

## Recommended Remediation

- [Specific server-side fix]
- [Defense in depth, if relevant]
- [Verification step]

---

*Draft only. Not submitted. Prepared for an authorized HackerOne program.*
