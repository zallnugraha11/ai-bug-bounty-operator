# HackerOne API Integration (Official, Read-Only)

The operator integrates the official HackerOne Hacker API
(<https://api.hackerone.com/hacker-resources/>) so Program Intelligence
does not have to scrape HTML. The integration is **read-only**: it
implements `GET` endpoints only. There is no report submission, no
program/scope modification, and no credential management. Every report
is drafted locally and submitted manually by the researcher.

## Setup — enter credentials once, agents find them automatically

After `git clone` + install, run this **once yourself in your own
terminal** (never type your token into an agent chat/prompt):

```bash
python3 core/scripts/setup-hackerone-credentials.py
# installed core: python3 ~/.bug-bounty-operator/core/scripts/setup-hackerone-credentials.py
```

It prompts for username + token (token hidden) and stores them in
exactly one local backend **outside the repo and workspace**:

1. OS keychain via `secret-tool` (GNOME Keyring), when available; else
2. `pass` (`hackerone/username`, `hackerone/api`), when a password
   store is initialized; else
3. `~/.bug-bounty-operator/hackerone-credentials.env` (dir `0700`,
   file `0600`; the loader refuses group/world-readable files).

From then on every agent run loads them automatically through the
shared client. Re-run setup to rotate, `... setup-hackerone-credentials.py status`
to see which source is configured (never prints values), and
`... remove` to delete them. Clone/update never overwrites the store
(it lives in your home state dir, not the repo).

Environment variables still work and win over the store when set
(useful for ephemeral/CI shells):

```bash
export H1_USERNAME="<your HackerOne username>"
export H1_API_TOKEN="<your HackerOne API token>"
```

Legacy aliases `HACKERONE_API_USERNAME` / `HACKERONE_API_TOKEN` are
accepted as a fallback, and `BBO_NO_CREDENTIAL_STORE=1` disables the
store (env-only). Resolution order per field: env → keychain → pass →
file. The client fails closed with a config error — and sends no
request — when nothing is configured. Credentials are never hardcoded,
never committed, never included in error messages (token, username,
and the `Basic …` blob are redacted), and are sent only as HTTP Basic
Auth to `api.hackerone.com`. If credentials are missing, agents must
instruct you to run setup — they must never ask for the token in chat.

Check setup without printing secrets:

```bash
python3 ~/.bug-bounty-operator/core/scripts/hackerone-api.py auth-check
```

(works only when `~/.bug-bounty-operator/core` is the installed core;
from a repo checkout use `python3 core/scripts/hackerone-api.py`.)

## Endpoints implemented

| Command | Endpoint | Notes |
| --- | --- | --- |
| `programs` | `GET /v1/hackers/programs` | Paginated; `--handle` filters by handle/name |
| `program <handle>` | `GET /v1/hackers/programs/{handle}` | Full detail incl. `policy` text |
| `structured-scopes <handle>` | `GET …/{handle}/structured_scopes` | All pages; separate strict rate bucket |
| `scope-exclusions <handle>` | `GET …/{handle}/scope_exclusions` | Report categories, not host rules |
| `weaknesses <handle>` | `GET …/{handle}/weaknesses` | Paginated |
| `fetch-program <handle> --program-dir DIR` | all of the above | Writes the normalized workspace (below) |

Base URL: `https://api.hackerone.com`. Auth: HTTP Basic
(`Authorization: Basic base64(username:token)`), `Accept: application/json`.

## Rate limits, pagination, caching

Official limits are enforced with token buckets (no blind bursts):

- Read operations: **600 requests/minute**
- Structured scopes: **50 requests/minute** (separate bucket)

Pagination uses `page[number]`/`page[size]` (max 100/page) following
`links.next` (same-host only; cross-host links are refused and rebuilt
on the API base), deduplicates by `(type, id)`, and stops on an empty
or fully-duplicate page. Beyond 10,000 structured scopes the documented
`filter[id__gt]` cursor continuation is used. `429`/`Retry-After` and
transient `5xx`/network errors are retried with exponential backoff.
A workspace-local GET cache (`scope/.hackerone-cache/`, 1h TTL,
gitignored) avoids duplicate requests within a refresh.

## What `fetch-program` writes

Only after **every** fetch succeeds (fail closed — a partial refresh
never clobbers the last good manifest; failures are recorded in
`scope/hackerone-fetch-error.json`):

| File | Content |
| --- | --- |
| `scope/policy.md` | API `policy` attribute verbatim under a metadata header |
| `scope/program-intelligence.json` | Authoritative manifest (schema 1.0 + `hackerone` extension) |
| `scope/in-scope.txt` / `scope/out-of-scope.txt` | Derived rule lists (JSON wins on conflict) |
| `scope/hackerone-snapshot.json` | Normalized program model snapshot + `retrieved_at` |
| `scope/api-program.json`, `api-structured-scopes.json`, `api-scope-exclusions.json`, `api-weaknesses.json` | Raw API payloads (credential-free) |

Normalized model: `core/bug-bounty/schemas/hackerone-program.schema.json`.

## Scope semantics (fail closed)

- An asset is in scope **only** when `eligible_for_submission` is
  exactly `true`. `false` or a missing flag ⇒ out of scope.
- `eligible_for_bounty=false` assets remain visible for research but
  are flagged `bounty_eligible=false` — agents must never promote them
  as bounty targets.
- `asset_type` is preserved twice: raw API value (`asset_type_raw`,
  e.g. `WILDCARD`) and normalized manifest `type`. A `DOMAIN`
  (`example.com`) never becomes a wildcard, and `*.example.com` never
  covers the apex. Unknown types map to `other`, never guessed.
- Scope exclusions are **report categories** (e.g. "missing security
  headers"), not host rules. They are preserved in
  `hackerone.scope_exclusions` and `testing_rules.notes`; they are
  never converted into out-of-scope asset rules.
- `max_severity`, per-asset `instruction`, eligibility flags, and
  `structured_scope_id` are kept on every manifest asset.
- The program policy remains authoritative: if the API policy and the
  program page disagree, stop and re-fetch. Never assume the whole
  company is in scope because one asset is.

## Staleness gate

`hackerone` manifests carry `retrieved_at` and `snapshot_ttl_hours`
(default 24h). `scope-check.py` refuses to authorize anything
(exit 2) from an API manifest whose fetch failed or whose snapshot is
older than the TTL — stale data is not valid authorization. Refresh
with `fetch-program`. Overrides exist for deliberate operator use
only: `--max-age-hours N`, env `BBO_SCOPE_MAX_AGE_HOURS`, or
`--allow-stale` (recorded in the JSON output). Hand-written manifests
without a `hackerone` block are unaffected.

## Agent integration

Program Intelligence is the **only** component that calls the HackerOne
API (via `core/scripts/hackerone-api.py` → `core/engine/hackerone_client.py`
→ `core/engine/program_intelligence.py`). All other agents receive the
normalized snapshot through the workspace handoff
(`scope/program-intelligence.json`, `scope/hackerone-snapshot.json`)
and must not call the API or handle credentials.

## Offline tests

```bash
python3 -I tests/hackerone/test_hackerone_api.py
python3 -I core/scripts/hackerone-api.py --mock-dir tests/hackerone/fixtures fetch-program acme --program-dir <dir>
```

Tests use mocked transports/fixtures only — no network, no real
credentials, no other program or account is probed.
