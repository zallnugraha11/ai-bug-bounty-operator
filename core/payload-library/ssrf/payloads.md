# SSRF Payload Notes

Prove server-side egress with a controlled collaborator. Do not retrieve cloud
metadata, internal credentials, or sensitive internal data. Do not scan internal
networks.

### SSRF-001 — Controlled OAST callback
- category: ssrf
- target_context: URL, webhook, image fetch, PDF renderer, import feature
- prerequisites: The server fetches a user-controlled URL
- objective: Prove the server can reach a controlled external endpoint
- validation: Unique DNS/HTTP interaction at the collaborator
- risk: low
- constraints: One callback; no internal target; no data exfiltration
- payload: `https://<unique-id>.oast.example/ssrf`
- mutations: http/https, query string, redirect to the same collaborator
- references: PortSwigger SSRF, OWASP WSTG

### SSRF-002 — Localhost reachability
- category: ssrf
- target_context: URL fetch on the server
- prerequisites: The fetch follows hostnames/IPs without an allowlist
- objective: Determine whether loopback is reachable
- validation: Response/timing difference for loopback vs a closed port, or a collaborator callback via a loopback redirect
- risk: medium
- constraints: Do not request sensitive paths; use `/` or a benign health path; no port scanning
- payload: `http://127.0.0.1/`
- mutations: `http://localhost/`, `http://[::1]/`, `http://127.1/`, `http://2130706433/`
- references: OWASP WSTG SSRF

### SSRF-003 — URL parser differential
- category: ssrf
- target_context: A host allowlist or URL validator
- prerequisites: The validator and the fetcher parse the URL differently
- objective: Bypass the host check while fetching the collaborator
- validation: Collaborator interaction while the validator sees an allowed host
- risk: medium
- constraints: Collaborator only; no internal target
- payload: `http://expected.example@<unique-id>.oast.example/`
- mutations: `http://<collab>#@expected.example`, `http://<collab>%2f@expected.example`, backslashes, encoded `@`
- references: PortSwigger SSRF parser differentials

### SSRF-004 — Redirect behavior
- category: ssrf
- target_context: URL fetch with redirects enabled
- prerequisites: A controlled endpoint can return a redirect
- objective: Test whether the fetcher follows a redirect to a different host
- validation: Collaborator receives the redirected request
- risk: low
- constraints: Controlled redirect only; no internal target
- payload: `https://<controlled-host>/redirect?to=https://<unique-id>.oast.example/`
- mutations: 301/302/307, relative Location, scheme-relative Location
- references: OWASP WSTG SSRF

### SSRF-005 — IPv4/IPv6 representation
- category: ssrf
- target_context: IP allowlist or naive string validation
- prerequisites: The fetch accepts IP literals
- objective: Determine whether alternate loopback representations are normalized
- validation: Response/timing difference or collaborator callback
- risk: medium
- constraints: Loopback only; no internal subnet scanning; no metadata
- payload: `http://[::ffff:127.0.0.1]/`
- mutations: `http://0177.0.0.1/`, `http://0x7f000001/`, `http://127.0.0.1.nip.io/`
- references: RFC 4291, OWASP SSRF

### SSRF-006 — Scheme handling
- category: ssrf
- target_context: URL parser that accepts multiple schemes
- prerequisites: The fetcher does not restrict schemes to http/https
- objective: Determine whether non-HTTP schemes are accepted
- validation: Parser error vs fetch attempt; use a benign target only
- risk: high
- constraints: Do not use `gopher://`, `dict://`, or `file://` against sensitive services; no internal protocol abuse
- payload: `file:///etc/hostname`
- mutations: `http://`, `https://`, `ftp://` (only if policy allows)
- references: URL scheme security, OWASP SSRF

### SSRF-007 — DNS rebinding assessment
- category: ssrf
- target_context: Host validation performed once, then fetch resolves again
- prerequisites: The app validates a hostname and later resolves it
- objective: Determine whether a rebinding domain can pass validation and resolve internally
- validation: Two different resolutions observed; controlled test only
- risk: high
- constraints: Controlled DNS only; no internal scanning; no metadata
- payload: `http://<rebind-domain>/`
- mutations: Short TTL, multiple A records, IPv4/IPv6 mix
- references: DNS rebinding research, OWASP SSRF
