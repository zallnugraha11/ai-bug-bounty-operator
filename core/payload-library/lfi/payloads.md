# LFI / Path Traversal Payload Notes

Use a benign file to prove inclusion. Do not read credentials, secrets, private
keys, production configuration, or other users' data.

### LFI-001 — Relative traversal to a benign file
- category: lfi
- target_context: File path, template name, language selector, image path
- prerequisites: User input is concatenated into a filesystem path
- objective: Read a known benign file outside the intended directory
- validation: The response contains the known content of `/etc/hostname`
- risk: low
- constraints: Benign file only; no secrets or application config
- payload: `../../../../etc/hostname`
- mutations: More/fewer `../`, URL encoding, double encoding
- references: OWASP WSTG LFI

### LFI-002 — Absolute path
- category: lfi
- target_context: File include/read parameter
- prerequisites: Absolute paths are accepted
- objective: Prove arbitrary file read
- validation: Known benign file content
- risk: low
- constraints: Benign file only
- payload: `/etc/hostname`
- mutations: URL encoding, null byte (legacy), trailing extension
- references: OWASP WSTG

### LFI-003 — Encoded traversal
- category: lfi
- target_context: Path parameter with basic `../` filtering
- prerequisites: The filter decodes after checking, or only blocks literal `../`
- objective: Bypass the traversal filter
- validation: Benign file content
- risk: low
- constraints: Benign file only; stop after one bypass
- payload: `..%2f..%2f..%2f..%2fetc%2fhostname`
- mutations: `%252f`, `....//`, `..%5c`, Unicode separators
- references: OWASP WSTG, PortSwigger path traversal

### LFI-004 — PHP filter wrapper (source disclosure)
- category: lfi
- target_context: PHP include/read sink
- prerequisites: `php://filter` is accepted
- objective: Prove file inclusion and source disclosure
- validation: Base64 source of a known non-sensitive file
- risk: medium
- constraints: Only a test file or an explicitly non-sensitive file; never read config, `.env`, or secrets
- payload: `php://filter/convert.base64-encode/resource=index.php`
- mutations: `resource=test.txt`, other filters (only benign)
- references: PHP stream wrappers, OWASP WSTG

### LFI-005 — Windows path
- category: lfi
- target_context: Windows-hosted application
- prerequisites: Path traversal is possible
- objective: Prove traversal with Windows separators
- validation: Known benign Windows file content
- risk: low
- constraints: Benign file only (`win.ini` existence); no secrets
- payload: `..\..\..\..\windows\win.ini`
- mutations: `..%5c`, mixed separators, drive letter
- references: OWASP WSTG, Windows path semantics

### LFI-006 — Null-byte legacy
- category: lfi
- target_context: Old PHP versions that append an extension
- prerequisites: The runtime is confirmed legacy and null bytes are accepted
- objective: Terminate the appended extension
- validation: Benign file content
- risk: low
- constraints: Legacy test only; benign file only
- payload: `../../../../etc/hostname%00.png`
- mutations: `%00`, raw null (rare), double encoding
- references: PHP historical null-byte issue

### LFI-007 — Log poisoning assessment
- category: lfi
- target_context: LFI with a writable log or session file
- prerequisites: A benign file inclusion is confirmed
- objective: Determine whether a controlled log line can be included
- validation: A unique marker appears in the included output
- risk: high
- constraints: Do not write webshells, PHP code, or persistence; marker text only; test environment only
- payload: `../../../../var/log/<test-log>`
- mutations: Access log, error log, session file (only with a test account)
- references: OWASP WSTG LFI, log poisoning research
