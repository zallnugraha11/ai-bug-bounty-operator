# Shared Runtime Engines

Three Python engines live in `core/engine/` and are exposed to agents through CLI
helpers in `core/scripts/`. Every engine is shared across agents; none of them
belong to a single specialist.

## Rate-budget controller

Helper: `rate-budget.py`

Before every in-scope active request (including HexStrike MCP tool calls),
acquire budget, perform the request, then record the response:

```bash
python3 ~/.bug-bounty-operator/core/scripts/rate-budget.py <program-dir> acquire '<url>' \
  --agent recon --tool curl
# exit 0 = allowed, 3 = defer/deny, 4 = policy/scope manifest error

curl ...

python3 ~/.bug-bounty-operator/core/scripts/rate-budget.py <program-dir> record '<url>' \
  --agent recon --tool curl --status 200
```

Defaults (overridden when the program policy is stricter):

- 2 requests/second per host
- 5 concurrent requests
- exponential backoff on HTTP 429/503 and timeouts
- duplicate fingerprint suppression within a 5-minute window
- fail-closed when scope or rate policy cannot be verified

Audit log: `testing/rate-budget-log.jsonl`

## Proof-based validation

Helper: `proof-validate.py`

Lifecycle:

`CANDIDATE → BASELINE → REPRODUCED → ROOT_CAUSE_VERIFIED → IMPACT_VERIFIED → CONFIRMED / REJECTED / NEEDS_INFO`

Validation evidence lives in `testing/validation-records/<finding-id>.json`.
Confidence is transparent and does not replace proof. A candidate cannot be
confirmed from status-code-only, reflection-only, or error-message-only signals.

```bash
python3 ~/.bug-bounty-operator/core/scripts/proof-validate.py <program-dir> F-example-001 --write --capsule
```

## Adaptive hypothesis engine

Helper: `hypothesis-engine.py`

Workflow: `OBSERVE → MODEL → HYPOTHESIZE → PRIORITIZE → TEST → ANALYZE → UPDATE`

Prioritization considers, with a transparent per-hypothesis breakdown:

- vulnerability class and auth-boundary proximity;
- stack / architecture alignment from recon and the application model;
- observation and test evidence supporting the claim;
- program-policy constraints from `program-intelligence.json`;
- negative test outcomes and refuting analysis (auto-stop when unfounded).

State file: `testing/hypothesis-board.json`. `prioritize` also refreshes the auto
section of `testing/hypotheses.md`.

```bash
python3 ~/.bug-bounty-operator/core/scripts/hypothesis-engine.py <program-dir> observe \
  --note 'login API returns JWT' --source recon
python3 ~/.bug-bounty-operator/core/scripts/hypothesis-engine.py <program-dir> prioritize
python3 ~/.bug-bounty-operator/core/scripts/hypothesis-engine.py <program-dir> next --limit 3
python3 ~/.bug-bounty-operator/core/scripts/hypothesis-engine.py <program-dir> techniques H-abc123
```

