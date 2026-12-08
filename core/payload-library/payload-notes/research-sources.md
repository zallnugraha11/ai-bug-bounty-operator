# Research Sources

Use these to understand the technique, not to copy payloads blindly. Adapt to the
observed parser, framework, and context.

## Core references

- OWASP Web Security Testing Guide (WSTG)
- OWASP API Security Top 10
- OWASP Application Security Verification Standard (ASVS)
- PortSwigger Web Security Academy
- PayloadsAllTheThings
- HackTricks
- MITRE CWE
- CVSS v3.1 specification
- RFC 7519 (JWT), RFC 7515 (JWS), RFC 7517 (JWK)
- OAuth 2.0 Security Best Current Practice
- Framework security documentation (Django, Rails, Spring, Express, Laravel, etc.)
- Database documentation (MySQL, PostgreSQL, MSSQL, Oracle, MongoDB)
- Vendor advisories and CVE records for the identified technology

## Local reference

The `pentest-book` skill contains an offline methodology and payload reference
(six2dez/pentest-book) at `~/.config/opencode/skill/pentest-book/book`. Use it as a
reference when a technique needs more depth. It is not a scanner and does not
authorize testing.

## How to use a source

1. Identify the exact context and technology.
2. Read the relevant section, not the whole repository.
3. Extract the technique and adapt the syntax.
4. Define a safe validation marker.
5. Check the program policy for restrictions.
6. Record the source in the payload metadata.

## Do not

- copy a payload list into a scanner;
- use a CVE proof-of-concept without understanding its side effects;
- run a public exploit against production;
- assume a payload works because it is popular;
- use a source that targets a different parser/framework without adaptation.

## CVE research

When a version fingerprint suggests a known CVE:

- confirm the version with a non-destructive check;
- read the advisory and the affected configuration;
- prefer a vendor-provided detection method;
- do not run a weaponized exploit;
- stop if the only proof is destructive or affects real users.
