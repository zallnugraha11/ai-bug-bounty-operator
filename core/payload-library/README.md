# Payload Library

A context-aware payload library for authorized, non-destructive security testing.
It is a reasoning aid, not a scanner wordlist.

## Rules

1. A payload is a hypothesis, not a magic string.
2. Identify the context before choosing a payload.
3. Use the smallest proof that demonstrates the behavior.
4. Never dump data, read secrets, execute a shell, upload malware, or affect real users.
5. Respect the program policy and the scope gate.
6. Record the payload ID, request, baseline, response difference, and evidence.
7. A WAF pass or HTTP 200 is not a vulnerability.

## Entry schema

```yaml
### XSS-001 — HTML body script execution
- category: xss
- target_context: HTML body
- prerequisites: Reflected input rendered without encoding
- objective: Prove script execution
- validation: alert(1) or console marker fires
- risk: low
- constraints: Test account only; no cookie theft; no defacement
- payload: <script>alert(1)</script>
- mutations: URL/HTML entity encoding only if the filter requires it
- references: OWASP WSTG, PortSwigger XSS
```

## Categories

| Directory | Focus |
| --- | --- |
| `xss/` | Reflected, stored, DOM, context-specific, CSP-aware |
| `sqli/` | Error, boolean, time, union, NoSQL/ORM probes |
| `ssrf/` | URL parser, scheme, redirect, DNS, OAST proof |
| `lfi/` | Path normalization, traversal, encoding |
| `rce/` | Command injection, safe marker execution |
| `ssti/` | Template/expression language evaluation |
| `jwt/` | Algorithm, signature, claim, key handling |
| `authentication/` | Session, reset, MFA, token lifecycle |
| `authorization/` | IDOR/BOLA, BFLA, object ownership |
| `api/` | Mass assignment, content type, versioning, GraphQL |
| `file-upload/` | Extension, MIME, signature, filename, storage |

## Notes

- `payload-notes/context-analysis.md`
- `payload-notes/mutation-engine.md`
- `payload-notes/waf-analysis.md`
- `payload-notes/validation-standard.md`
- `payload-notes/selection-matrix.md`
- `payload-notes/research-sources.md`

## Safety boundary

The library intentionally excludes:

- reverse shells, webshells, bind shells, and persistence;
- database dumping, file read/write via SQLi, OS command execution via SQLi;
- cloud metadata retrieval, internal network scanning, credential theft;
- malware, polyglot executables, and destructive file uploads;
- DoS, high-volume brute force, and credential stuffing;
- social engineering, phishing, and physical attacks.
