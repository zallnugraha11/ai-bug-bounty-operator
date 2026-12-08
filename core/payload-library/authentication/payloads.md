# Authentication Payload Notes

Use researcher-controlled accounts. No credential stuffing, password spraying,
default-credential attacks against real users, or real-account takeover.

### AUTH-001 — Password reset token reuse
- category: authentication
- target_context: Password reset flow
- prerequisites: A reset token for a test account
- objective: Determine whether a reset token is single-use
- validation: The same test token successfully resets the password twice
- risk: medium
- constraints: Test account only; restore the test password afterward
- payload: `POST /reset` with the same token twice
- mutations: Second use after a successful reset; token after password change
- references: OWASP WSTG authentication

### AUTH-002 — Reset token predictability
- category: authentication
- target_context: Token generation
- prerequisites: Several test-account reset tokens can be requested
- objective: Assess entropy and structure without brute force
- validation: Tokens show a predictable sequence or insufficient entropy
- risk: medium
- constraints: A handful of tokens; no enumeration or brute force
- payload: Compare length, alphabet, timestamp correlation, and sequence
- mutations: N/A (analysis, not a payload)
- references: OWASP WSTG, NIST SP 800-63

### AUTH-003 — Session fixation
- category: authentication
- target_context: Cookie-based session
- prerequisites: A pre-login session cookie can be set
- objective: Determine whether the session ID rotates on login
- validation: The pre-login cookie remains valid after authentication
- risk: high
- constraints: Test account only; no victim interaction
- payload: `Cookie: SESSION=<attacker-chosen-test-value>` before login
- mutations: Different cookie names, URL-based sessions
- references: OWASP WSTG session fixation

### AUTH-004 — Logout/session invalidation
- category: authentication
- target_context: Session or token lifecycle
- prerequisites: A test session/token
- objective: Determine whether logout or password change invalidates the session
- validation: The old test session still accesses the account
- risk: high
- constraints: Test account only
- payload: Reuse the old `Cookie`/`Authorization` after logout
- mutations: Password change, role change, MFA reset
- references: OWASP WSTG session management

### AUTH-005 — MFA gate bypass
- category: authentication
- target_context: MFA challenge flow
- prerequisites: A test account with MFA enabled
- objective: Determine whether post-MFA endpoints are reachable before the challenge
- validation: A protected test endpoint responds successfully without MFA
- risk: high
- constraints: Test account only; no real-user bypass
- payload: `GET /account/settings` with the pre-MFA session
- mutations: Direct API call, response manipulation, code reuse, backup code reuse
- references: OWASP WSTG authentication

### AUTH-006 — OAuth state / redirect validation
- category: authentication
- target_context: OAuth/OIDC login
- prerequisites: A test client and test account
- objective: Determine whether `state` and `redirect_uri` are enforced
- validation: A manipulated test callback is accepted
- risk: high
- constraints: Test client only; no real-user consent phishing
- payload: `redirect_uri=https://<controlled-test-host>/callback`
- mutations: Missing `state`, prefix/suffix match, subdomain, encoded redirect
- references: OAuth 2.0 security best practices, OWASP

### AUTH-007 — Account enumeration
- category: authentication
- target_context: Login, registration, reset
- prerequisites: A test account and a non-existent account
- objective: Determine whether responses differ meaningfully
- validation: A consistent, reproducible difference in message/status/timing
- risk: low
- constraints: Two or three requests; no bulk enumeration
- payload: Compare `test@example.com` vs `nonexistent@example.com`
- mutations: Login, reset, registration, invite
- references: OWASP WSTG
