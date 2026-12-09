# Autonomous HackerOne Workflow

This is the execution contract for `bug-bounty-operator` and its specialists.
The orchestrator may adapt the order when the evidence requires it, but the
scope gate and the validation gate are mandatory.

## Phase map

| Phase | Owner | Input | Output | Gate |
| --- | --- | --- | --- | --- |
| 0. Init | Orchestrator | Program URL | Program workspace | No target traffic |
| 1. Program intelligence | `program-intelligence` | Program URL, optional policy export | `scope/*` | Scope manifest validates |
| 2. Recon | `recon` | Scope manifest | `recon/*` | Passive first; every active target passes scope check |
| 3. Attack surface | Orchestrator + `application-model-builder` | Recon outputs | `attack-surface/attack-surface.md` | Web and API surfaces identified or marked absent |
| 4. Hypotheses | Orchestrator | Attack surface | `testing/hypotheses.md` | Each hypothesis tied to evidence |
| 5. Testing | `web-security`, `api-security` | Hypotheses, payload library | `findings/candidates/*.json` | Targeted, non-destructive, logged |
| 6. Validation | `validation` | Candidates | `testing/validation.md`, `evidence/*` | Reproduced, root cause, impact |
| 7. Attack path | `attack-path` | Confirmed findings | `findings/attack-paths/*` | Chain Gate |
| 8. Evidence | `validation` | Confirmed findings | Sanitized evidence + manifest | No secrets/PII |
| 9. Report | `report-writer` | Confirmed findings | `reports/*` | Draft only; 14-section format |

## Phase 0 — Initialization

1. Parse the program handle from the URL.
2. Create the workspace:

   ```bash
   ~/.bug-bounty-operator/core/scripts/new-program.sh <program-slug>
   ```

3. If the directory exists, read `workspace.json` and continue only for the same
   program. Never overwrite previous results.
4. Check optional tooling:

   ```bash
   opencode mcp list
   command -v subfinder httpx nuclei ffuf sqlmap nmap katana
   ```

5. Do not send any request to a target yet.

## Phase 1 — Program Intelligence

Two input modes reach this phase. **HackerOne mode** (program URL) is
the flow below. **Direct-target mode**: the researcher inputs a target
directly (host / `*.wildcard` / URL / IP / CIDR) for their own asset or
written-authorized engagement; the orchestrator first records an
explicit authorization confirmation, then Program Intelligence runs
`new-target.py ... --i-confirm-authorized`, which scaffolds the same
`scope/*` artifacts from the declaration (no HackerOne API/page,
conservative defaults, never widened rules). Everything after Phase 1
is identical — recon, testing, and validation gate on the same manifest.

The `program-intelligence` agent must:

- fetch the program via the official HackerOne Hacker API when
  credentials are configured — env `H1_USERNAME`/`H1_API_TOKEN` or the
  one-time local store the researcher sets up once with
  `setup-hackerone-credentials.py` (the only API caller in the whole
  workflow; read-only GETs, see `docs/HACKERONE-API.md`). If neither
  is configured, tell the user to run setup once themselves; never
  ask for a token in chat:

  ```bash
  python3 ~/.bug-bounty-operator/core/scripts/hackerone-api.py fetch-program <handle> --program-dir <program-dir>
  ```

  This writes `scope/policy.md` (API policy verbatim),
  `scope/program-intelligence.json` (incl. the `hackerone` snapshot
  block with `retrieved_at`/`snapshot_ttl_hours`), the text rule
  files, `scope/hackerone-snapshot.json`, and raw `scope/api-*.json`.
  Only `eligible_for_submission=true` structured scopes enter
  in-scope; scope exclusions stay report categories. If the API is
  unavailable or credentials are absent, fall back to the program
  page fetch below and mark confidence accordingly — never guess;
- fetch the HackerOne program page and policy (fallback / cross-check);
- preserve the raw policy and a normalized `policy.md`;
- extract in-scope and out-of-scope assets;
- extract testing restrictions, rate limits, notification rules, and test-account rules;
- write and schema-validate `program-intelligence.json`;
- generate `in-scope.txt` and `out-of-scope.txt`;
- run an offline scope self-check.

**Gate:** if the policy cannot be read, if the in-scope list is empty, if
active testing is prohibited, or if an API-derived snapshot is stale
or failed and cannot be refreshed, the engagement stops before recon
(`scope-check.py` fails closed on stale snapshots).

## Phase 2 — Reconnaissance

Passive first:

1. Certificate transparency, search-engine indexing, public DNS, `subfinder`,
   `amass -passive`.
2. Resolve and deduplicate.
3. Probe only hosts that pass the scope gate.
4. Fingerprint technologies and WAF/CDN.
5. Crawl a small, representative set of pages.
6. Discover API specs, GraphQL endpoints, JS assets, and auth entry points.
7. Record takeover candidates without claiming them.

**Gate:** every active step must have a matching scope-check log entry.
Out-of-scope discoveries are recorded but not probed.

## Phase 3 — Attack Surface Mapping

Build a model, not a list:

- components and hosts;
- user roles and permissions;
- authentication and session mechanisms;
- web routes and API routes;
- sensitive functionality and data flows;
- trust boundaries and authorization boundaries;
- input entry points;
- unknowns that require testing.

Use the `application-model-builder` skill. Mark unknowns as `UNKNOWN`; do not
fill them with assumptions.

## Phase 4 — Hypotheses

Write `testing/hypotheses.md`. Each hypothesis has:

- ID (`H-001`, `H-002`, ...);
- asset, endpoint, method, parameter;
- vulnerability class;
- evidence/rationale;
- expected signal;
- test plan;
- risk and stop condition;
- skill to load;
- priority.

Prioritize authorization, authentication, business logic, and access-control
issues over cosmetic findings. Skip classes with no supporting surface.

## Phase 5 — Controlled Testing

### Routing

- Web pages, forms, sessions, uploads, business workflows → `web-security`.
- REST, GraphQL, JSON APIs, mobile backends, API docs → `api-security`.
- JWT present in either → the relevant agent loads `hunt-jwt-crypto`.
- Both surfaces present → run both, but serialize if they share a host and
  could collide on rate limits.

### Handoff payload

Every specialist prompt must include:

```text
program_dir: <workspace>/<slug>
scope_manifest: <program_dir>/scope/program-intelligence.json
rate_limit: <rps> rps, <concurrency> concurrent
hypotheses: H-001, H-004, H-007
allowed_assets: <explicit list>
output: <program_dir>/findings/candidates/
constraints: <program-specific restrictions>
```

### Testing rules

- One variable at a time.
- Baseline first.
- Payload ID recorded.
- Scope check recorded.
- No destructive methods.
- No data extraction beyond the minimum proof.
- No high-volume fuzzing or brute force.
- Stop when the mechanism is proven.

## Phase 6 — Validation

For each candidate:

1. Re-read the candidate and the original evidence.
2. Reproduce from scratch with the smallest request set.
3. Verify the root cause.
4. Demonstrate impact with researcher-controlled data.
5. Rule out caching, CDN variance, shared fixtures, and client-side-only effects.
6. Sanitize evidence.
7. Set status and confidence.
8. Write the validation record.

**Gate:** no report without `status: confirmed`.

## Phase 7 — Attack Paths

Only confirmed findings can be chain steps. Apply the Chain Gate:

- each step independently verified;
- the connection demonstrated;
- a real trust/privilege boundary crossed;
- impact demonstrated safely;
- no out-of-scope or real-user dependency.

If a link is missing, mark it and delegate one minimal verification to
`validation`. Do not run a second broad test campaign.

## Phase 8 — Evidence

Every confirmed finding gets:

```text
evidence/<finding-id>/
├── request.http
├── response.http
├── baseline.http
├── notes.md
├── screenshot-*.png   (only if essential)
└── manifest.json
```

Sanitize cookies, `Set-Cookie`, `Authorization`, API keys, CSRF tokens, and
third-party PII. Record SHA-256 hashes in the manifest.

## Phase 9 — Reports

Use the 14-section HackerOne format in `REPORT-STANDARD.md`.

- One report per root cause, not per endpoint variant.
- Chains get one report with the chain impact.
- Reports are drafts; never submit.
- The engagement summary goes to `reports/engagement-summary.md`.

## Finding lifecycle

```text
candidate -> validating -> confirmed -> report draft
                      \-> rejected
                      \-> needs-info
                      \-> duplicate
                      \-> out-of-scope
```

Deduplicate by `asset + endpoint + parameter + class + root cause`.

## Logging format

Append to `testing/execution-log.md`:

```text
2026-12-08T16:00:00Z | phase=web | H-003 | https://app.example.com | GET /api/x?id=1 | payload=SQLI-002 | scope=IN_SCOPE | 200/512B/0.42s | boolean difference | evidence/...
```

Never overwrite the log. Use UTC ISO-8601.

## Stop conditions

- Policy unreadable or contradictory.
- Target out of scope.
- Automated testing prohibited.
- Required test account absent.
- Destructive or real-user impact unavoidable.
- Rate limit would be exceeded.
- Evidence cannot be sanitized.
- Legal, privacy, or safety boundary reached.

## Parallelization

- Program intelligence and workspace setup are sequential.
- Recon must finish before attack-surface mapping.
- Web and API testing may run in parallel only on disjoint hosts or with a
  shared conservative rate budget.
- Validation is independent per finding and may run in parallel.
- Attack paths depend on validated findings.
- Reports depend on validation and evidence.
