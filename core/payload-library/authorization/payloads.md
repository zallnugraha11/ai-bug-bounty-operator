# Authorization Payload Notes

Use two researcher-controlled accounts (`$TEST_USER_A`, `$TEST_USER_B`). Prove
access to the second test account's object. Do not enumerate real users.

### AUTHZ-001 — Object ID swap
- category: authorization
- target_context: REST/JSON object endpoint
- prerequisites: Two test accounts, each with one object
- objective: Determine whether ownership is checked server-side
- validation: User A receives User B's test object
- risk: medium
- constraints: One object; no bulk enumeration; test data only
- payload: `GET /api/objects/<USER_B_OBJECT_ID>` as User A
- mutations: Numeric, UUID, slug, encoded ID, case
- references: OWASP API1 BOLA, OWASP WSTG IDOR

### AUTHZ-002 — Nested object access
- category: authorization
- target_context: Nested routes such as `/orgs/{org}/users/{user}`
- prerequisites: Two test tenants/orgs
- objective: Test whether the parent object's ownership is enforced
- validation: User A reads User B's nested test object
- risk: medium
- constraints: Test orgs only
- payload: `GET /orgs/<A_ORG>/users/<B_USER_ID>` and `/orgs/<B_ORG>/users/<B_USER_ID>`
- mutations: Swap parent, child, both; trailing slash
- references: BOLA research, OWASP API1

### AUTHZ-003 — Batch endpoint inclusion
- category: authorization
- target_context: Batch/bulk API
- prerequisites: Batch endpoint accepts an array of IDs
- objective: Determine whether each item is authorized
- validation: The response includes User B's test object
- risk: medium
- constraints: One batch containing one foreign test ID; no mass enumeration
- payload: `{"ids":["<A_OBJECT>","<B_OBJECT>"]}`
- mutations: Mixed valid/invalid, duplicate IDs, nested arrays
- references: OWASP API1, batch authorization research

### AUTHZ-004 — Route/method bypass
- category: authorization
- target_context: Admin or privileged route
- prerequisites: A low-privilege test account
- objective: Determine whether alternate routes/methods skip authorization
- validation: A privileged test action succeeds for the low-privilege account
- risk: high
- constraints: Test objects only; no real configuration change
- payload: `POST /admin/users` with a low-privilege test session
- mutations: `GET`, `PUT`, `PATCH`, `X-HTTP-Method-Override`, `/Admin`, trailing slash, `..;/`
- references: OWASP API5 BFLA, path normalization research

### AUTHZ-005 — GraphQL node ID swap
- category: authorization
- target_context: GraphQL `node(id:)` or object lookup
- prerequisites: Two test accounts and their object IDs
- objective: Determine whether GraphQL resolvers enforce ownership
- validation: User A retrieves User B's test object
- risk: medium
- constraints: One object; no query batching abuse
- payload: `query { node(id:"<B_OBJECT_ID>") { ... on TestObject { id } } }`
- mutations: Global ID encoding, aliases, nested fields
- references: OWASP GraphQL, BOLA research

### AUTHZ-006 — Tenant header manipulation
- category: authorization
- target_context: Multi-tenant API using a tenant/org header
- prerequisites: Two test tenants
- objective: Determine whether the server trusts a client-supplied tenant identifier
- validation: User A accesses User B's test tenant data
- risk: high
- constraints: Test tenants only
- payload: `X-Tenant-ID: <B_TENANT>` or `tenant_id=<B_TENANT>` in the body
- mutations: `X-Org-ID`, `X-Account-ID`, query/body/header variants
- references: Multi-tenant authorization research

### AUTHZ-007 — Forced browsing to privileged UI
- category: authorization
- target_context: Admin/staff web UI
- prerequisites: A low-privilege test account
- objective: Determine whether hidden UI routes enforce authorization
- validation: A privileged test page/action loads for the low-privilege account
- risk: medium
- constraints: Read-only test pages; no real changes
- payload: `GET /admin/settings` with the low-privilege test session
- mutations: Direct route, API equivalent, static asset, feature flag
- references: OWASP WSTG authorization
