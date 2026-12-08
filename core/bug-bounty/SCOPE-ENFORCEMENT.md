# Scope Enforcement

The engagement is authorized only for assets that the written HackerOne program
policy places in scope, subject to every restriction in that policy. A program
URL, a public bug bounty page, or a search result is not authorization.

## Source of truth

1. The program policy text saved at `scope/policy.md`.
2. The structured manifest at `scope/program-intelligence.json`.
3. The derived text rules at `scope/in-scope.txt` and `scope/out-of-scope.txt`.

If they disagree, the JSON manifest is authoritative, but the discrepancy must be
fixed before testing. If the policy itself is ambiguous, stop.

## Rule semantics

The offline gate is deliberately strict:

| Rule | Matches |
| --- | --- |
| `example.com` | exact host only |
| `*.example.com` | subdomains only, not the apex |
| `https://app.example.com/path/*` | URL prefix/glob |
| `example.com/api/*` | host plus path prefix |
| `10.0.0.0/8` | IPv4 network |
| `2001:db8::/32` | IPv6 network |
| `*` | wildcard, avoid unless the policy explicitly says so |

A bare domain does **not** implicitly authorize its subdomains. When the policy
means "apex and all subdomains", record both:

```text
example.com
*.example.com
```

This prevents a broad wildcard from silently authorizing an asset the program
did not intend to include.

## Out-of-scope precedence

If a target matches both an in-scope and an out-of-scope rule, it is **out of
scope**. Examples:

- in scope: `*.example.com`
- out of scope: `admin.example.com`
- result: `admin.example.com` is denied.

- in scope: `10.0.0.0/8`
- out of scope: `10.1.2.3`
- result: `10.1.2.3` is denied.

## Scope gate

Run before every active request, DNS brute force, HTTP probe, crawl, or scanner:

```bash
python3 ~/Documents/hunt/hackerone/bin/scope-check.py \
  ~/Documents/hunt/hackerone/<program-slug> \
  <target> --json
```

Exit codes:

| Code | Meaning | Action |
| --- | --- | --- |
| `0` | in scope | proceed, subject to policy restrictions |
| `1` | out of scope | do not test; record the denial if relevant |
| `2` | manifest missing/invalid | stop and fix program intelligence |

The check is offline. It does not resolve DNS or contact the target.

## What the gate does not decide

The gate answers "is this asset in scope?". It does not answer:

- whether a vulnerability class is excluded;
- whether automated scanning is allowed;
- whether brute force or rate-limit testing is allowed;
- whether a test account or prior notification is required;
- whether a third-party provider is in scope;
- whether data access is permitted.

Those come from `scope/program-intelligence.json` (`testing_rules`) and
`scope/policy.md`. The orchestrator and specialists must read them.

## Third parties and shared infrastructure

Do not test a third-party service just because it is reachable from an in-scope
asset. Do not use an in-scope host as a proxy to reach an out-of-scope host. If a
chain requires a third party, check the policy's third-party rules and stop if
the answer is unclear.

## Wildcards and discovery

Discovering a subdomain does not authorize it. A subdomain found via certificate
transparency, JS, DNS, or search must still pass the gate.

If a wildcard is in scope but a specific subdomain is out of scope, the
out-of-scope rule wins. Do not "test around" an exclusion by using a sibling,
a CDN alias, or a CNAME.

## Program intelligence checklist

Before active testing, confirm:

- [ ] `program-intelligence.json` validates against the schema.
- [ ] `in-scope.txt` and `out-of-scope.txt` are non-empty and consistent.
- [ ] The policy's prohibited techniques are recorded.
- [ ] The rate limit is recorded (or a conservative default is set).
- [ ] Test-account and notification requirements are recorded.
- [ ] Out-of-scope vulnerability classes are recorded.
- [ ] The scope self-check passes for representative assets.
- [ ] The orchestrator has read the policy, not only the subagent summary.

## Conservative defaults

When the policy is silent:

- 2 requests/second per host.
- 5 concurrent connections.
- Passive recon before active.
- No brute force, no DoS, no credential attacks.
- No data extraction beyond one minimal proof.
- No file upload beyond a benign marker.
- No third-party testing.
- Stop and ask rather than assume.

## Common mistakes

- Treating `example.com` as a wildcard.
- Testing the apex when only `*.example.com` is in scope.
- Testing an out-of-scope admin host because it resolves from an in-scope domain.
- Treating a public API spec as authorization for every server in it.
- Testing a mobile backend hosted by a third party without checking the policy.
- Ignoring vulnerability-class exclusions.
- Forgetting that a chain's final asset can be out of scope even when the first
  step is in scope.
