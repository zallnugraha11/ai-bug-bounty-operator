# API Payload Notes

Use test accounts and test objects. No real-user data, production privilege
escalation, destructive methods, or high-volume requests.

### API-001 — Mass assignment probe
- category: api
- target_context: Profile/account/org update
- prerequisites: A test account and its update endpoint
- objective: Determine whether privileged fields are accepted from the client
- validation: The test object's field changes and is returned by the API
- risk: high
- constraints: Test account only; no real privilege escalation
- payload: `{"role":"admin","is_admin":true,"verified":true}`
- mutations: `roles`, `permissions`, `tenant_id`, `owner_id`, `price`, `balance`, `status`
- references: OWASP API3 mass assignment

### API-002 — Content-Type switching
- category: api
- target_context: Endpoint accepts JSON, form, or XML
- prerequisites: The endpoint has a JSON body
- objective: Determine whether alternate parsers bypass validation
- validation: A field rejected in JSON is accepted in form/XML
- risk: medium
- constraints: Test account only
- payload: `Content-Type: application/x-www-form-urlencoded` with `role=admin`
- mutations: `application/xml`, `multipart/form-data`, missing Content-Type
- references: OWASP API security, parser differentials

### API-003 — Duplicate keys / parameter pollution
- category: api
- target_context: JSON or query parser
- prerequisites: The backend uses a parser with duplicate-key behavior
- objective: Determine which value wins and whether validation is bypassed
- validation: The unauthorized value is applied to the test object
- risk: high
- constraints: Test account only
- payload: `{"role":"user","role":"admin"}`
- mutations: `role=user&role=admin`, array `["user","admin"]`, nested keys
- references: OWASP API mass assignment, HTTP parameter pollution

### API-004 — Method and version variation
- category: api
- target_context: Versioned REST API
- prerequisites: Multiple versions or methods are reachable
- objective: Determine whether an older version or alternate method has weaker controls
- validation: The test action succeeds on the weaker route
- risk: high
- constraints: Test objects only; no destructive method
- payload: `PATCH /v1/users/<test-id>` vs `PUT /v2/users/<test-id>`
- mutations: `X-HTTP-Method-Override`, `/beta`, `/legacy`, trailing slash
- references: OWASP API9 improper inventory

### API-005 — GraphQL introspection and aliases
- category: api
- target_context: GraphQL endpoint
- prerequisites: The endpoint accepts GraphQL
- objective: Map schema and test object authorization with aliases
- validation: Introspection returns types; alias query returns another test object
- risk: medium
- constraints: No depth bombs, no recursive queries, no batching abuse
- payload: `{"query":"{__schema{types{name}}}"}`
- mutations: `node(id:)`, aliases for two test IDs, fragments
- references: OWASP GraphQL, GraphQL introspection

### API-006 — Rate-limit boundary
- category: api
- target_context: Login, OTP, reset, search
- prerequisites: Policy allows a bounded rate-limit assessment
- objective: Determine whether a limit exists and how it behaves
- validation: `429`/`Retry-After` or lockout after a small number of requests
- risk: low
- constraints: Small, bounded request count; no brute force; stop at first signal
- payload: 10–20 spaced requests to the same test endpoint
- mutations: Per-account vs per-IP; header variations
- references: OWASP API4, program policy

### API-007 — Shadow API comparison
- category: api
- target_context: Deprecated or versioned API
- prerequisites: An old spec/route is known and in scope
- objective: Compare auth/validation between old and current versions
- validation: The old version exposes a behavior the current one blocks
- risk: medium
- constraints: In-scope host only; test account; no data dump
- payload: `GET /v1/<resource>` vs `GET /v2/<resource>`
- mutations: Beta/legacy prefixes, header-based versioning
- references: OWASP API9, shadow API research
