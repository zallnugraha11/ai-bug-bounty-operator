# JWT Payload Notes

Use researcher-controlled test identities. Do not take over a real account. Do not
use a leaked token. Do not run unbounded cracking.

### JWT-001 — `alg:none` acceptance
- category: jwt
- target_context: JWT-based authentication
- prerequisites: The server accepts a token with `"alg":"none"`
- objective: Determine whether signature verification can be stripped
- validation: A forged token with a test claim is accepted
- risk: high
- constraints: Test account only; no real-user impersonation
- payload: `jwt_tool <token> -X a`
- mutations: `none`, `None`, `NONE`; empty signature
- references: OWASP JWT, jwt_tool documentation

### JWT-002 — RS256 → HS256 key confusion
- category: jwt
- target_context: RSA-signed JWT, public key exposed
- prerequisites: The server uses the public key as an HMAC secret
- objective: Forge a token signed with the public key as HS256
- validation: The server accepts the forged token for the test identity
- risk: high
- constraints: Test identity only; no real-account takeover
- payload: `jwt_tool <token> -X k -pk public.pem`
- mutations: Different public key formats (PEM/DER), header `kid`
- references: CVE-class JWT key confusion research

### JWT-003 — Weak HMAC secret
- category: jwt
- target_context: HS256 token
- prerequisites: A captured test token is available
- objective: Determine whether the signing secret is weak
- validation: The cracked secret verifies a modified test token
- risk: medium
- constraints: Small wordlist, time limit, test token only
- payload: `hashcat -m 16500 -a 0 token.txt /usr/share/wordlists/rockyou.txt`
- mutations: `jwt_tool <token> -C -d wordlist.txt`
- references: Hashcat mode 16500, jwt_tool

### JWT-004 — Claim validation
- category: jwt
- target_context: JWT authorization claims
- prerequisites: A valid test token exists
- objective: Test whether `sub`, `role`, `tenant`, `exp`, `aud`, or `iss` are enforced
- validation: A modified claim changes authorization for the test account
- risk: high
- constraints: Test accounts only; no real-user data
- payload: `{"sub":"TEST_USER_B","role":"admin","tenant_id":"TEST_TENANT_B"}`
- mutations: Expired `exp`, wrong `aud`, wrong `iss`, missing claims
- references: OWASP JWT, RFC 7519

### JWT-005 — `kid` injection
- category: jwt
- target_context: JWT header `kid` used to select a key
- prerequisites: The server uses `kid` in a file path, query, or command
- objective: Determine whether `kid` can influence key selection
- validation: A test token signed with a controlled/known key is accepted
- risk: high
- constraints: No sensitive file read, no command execution, no real account; only if policy explicitly allows
- payload: `{"kid":"../../test/key"}` (controlled test key only)
- mutations: Path traversal, SQLi syntax, URL, empty value
- references: JWT `kid` injection research

### JWT-006 — `jku` / `x5u` trust
- category: jwt
- target_context: JWT header `jku` or `x5u`
- prerequisites: The server fetches a key set from the header
- objective: Determine whether an attacker-controlled JWKS is trusted
- validation: A token signed by a controlled test key is accepted
- risk: high
- constraints: Controlled test key only; no external exfiltration; test account
- payload: `{"jku":"https://<controlled-host>/jwks.json"}`
- mutations: `x5u`, allowlisted host bypass, redirect
- references: OWASP JWT, RFC 7515

### JWT-007 — Expiry and rotation
- category: jwt
- target_context: Access/refresh token lifecycle
- prerequisites: A test access and refresh token pair
- objective: Test whether expired/revoked tokens are still accepted
- validation: An expired/revoked test token still works
- risk: medium
- constraints: Test account only
- payload: `Authorization: Bearer <expired-test-token>`
- mutations: Expired `exp`, reused refresh token, logout then reuse
- references: OAuth 2.0 security best practices
