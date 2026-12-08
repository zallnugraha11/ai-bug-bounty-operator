# Advanced Payload Intelligence Engine

The operator does not spray generic scanner payloads. Every payload is a
testable hypothesis derived from the target's technology, input context, parser,
validation, encoding, and observed behavior.

## 1. Context analysis before payload selection

Answer these before sending anything:

| Question | Why it matters |
| --- | --- |
| What is the vulnerability class? | Determines the sink and proof. |
| What technology/framework is the target? | Determines syntax, parsing, and likely filters. |
| What language/backend is likely? | SQL dialect, template engine, shell, path semantics. |
| Where does the input land? | HTML, attribute, JS, URL, SQL string, JSON, XML, template, path, shell. |
| What is the request structure? | Query, body, JSON key, multipart, header, cookie, path segment. |
| What Content-Type is accepted? | JSON/form/XML/multipart changes parser behavior. |
| What encoding is applied? | URL, HTML entity, Unicode, base64, double encoding. |
| What validation exists? | Type, length, allowlist, regex, schema, WAF. |
| What output encoding exists? | HTML entity, JS escaping, URL encoding, SQL escaping. |
| What sanitization exists? | Strip, replace, normalize, decode, reject. |
| Is there a WAF/filter? | Changes which mutations are worth trying. |
| What does the baseline response look like? | The control for every comparison. |

If the context is unknown, do not guess a payload. Make one observation request
that distinguishes the likely contexts, then choose.

## 2. Selection matrix

| Observed context | Class | First probe | Proof |
| --- | --- | --- | --- |
| HTML body reflection | XSS | `<b>marker</b>` then `<script>alert(1)</script>` | Script executes |
| HTML attribute | XSS | `"` breakout then `onmouseover=alert(1)` | Event fires |
| JS string | XSS | `';alert(1);//` or `</script>` breakout | Script executes |
| URL/href | XSS | `javascript:alert(1)` | Navigation executes |
| SVG upload/render | XSS | `<svg onload=alert(1)>` | Script executes |
| SQL string | SQLi | `'` then boolean pair | Error/boolean/time difference |
| Numeric SQL | SQLi | `1 AND 1=1` vs `1 AND 1=2` | Boolean difference |
| JSON API | NoSQLi / mass assignment | `{"$ne":null}`, privileged field | Operator/field applied |
| URL fetch parameter | SSRF | Collaborator URL | OAST callback |
| File path | LFI | `../../../../etc/hostname` | Benign file content |
| Template input | SSTI | `{{7*7}}`, `${7*7}` | Evaluated result `49` |
| OS command | Command injection | `;echo MARKER_49;` | Marker in output |
| JWT | Crypto | `alg:none`, key confusion, weak secret | Forged token accepted |
| Object ID | IDOR/BOLA | Second test account's ID | Cross-account object |
| Upload | File upload | Benign `.txt` with marker | Stored/accessible/parsed |

This matrix is a starting point, not a license to test every row. Only test rows
supported by the attack surface and allowed by policy.

## 3. Mutation engine

Apply mutations only when the observed parser/filter makes them relevant:

- URL encoding: `%3C`, `%22`, `%27`, `%00`
- Double encoding: `%253C`, `%2522`
- Unicode: full-width, overlong, homoglyph, `\u003c`
- HTML entities: `&#x3C;`, `&lt;`, `&#60;`
- Case variation: `ScRiPt`, `SeLeCt`
- Whitespace: tabs, newlines, comments, `/**/`
- SQL comments: `-- -`, `#`, `/* */`
- Parameter duplication: `id=1&id=2`
- JSON structure: nested objects, arrays, duplicate keys, type changes
- Content-Type: JSON ↔ form ↔ XML ↔ multipart
- Method variation: GET/POST/PUT/PATCH, `X-HTTP-Method-Override`
- Path variation: trailing slash, encoded slash, dot segments
- Header variation: `X-Forwarded-For`, `X-Original-URL`, `X-Rewrite-URL`

Rules:

- One mutation at a time.
- Keep a baseline for every mutation.
- Do not brute force a WAF.
- Do not treat a `200` as success.
- Do not mutate blindly; explain what parser behavior the mutation targets.

## 4. WAF and filtering analysis

1. Identify filtering: status changes, generic block pages, header changes,
   truncated bodies, timing, or silent normalization.
2. Compare responses for the same semantic payload with different encodings.
3. Identify the rejected token or structure.
4. Infer normalization: decode-then-filter, filter-then-decode, recursive decode.
5. Test a small set of relevant encodings/alternate syntaxes.
6. Confirm whether the payload reaches the application component.
7. Record the result; do not escalate rate or volume.

Never assume "WAF bypassed" means "vulnerability confirmed". A payload that
passes a filter but never reaches a sink is not a finding.

## 5. Testing ladder

```text
1. Baseline request
2. Input discovery
3. Context identification
4. Payload selection (with a reason)
5. Relevant mutation
6. Controlled test (one variable)
7. Response analysis
8. Validation (sink/behavior proof)
9. Evidence capture (minimal, sanitized)
10. Classification (confidence, severity, FP risks)
```

At every step, record the payload ID, request, baseline, result, and evidence.

## 6. Validation standard

Distinguish:

| Stage | Meaning | Sufficient for a finding? |
| --- | --- | --- |
| Sent | Request left the client | No |
| Received | Server accepted the request | No |
| Processed | Input reached application logic | No |
| Reached sink | Input reached the dangerous operation | Not alone |
| Triggered behavior | The tested behavior occurred | Usually yes, if reproducible |
| Confirmed vulnerability | Root cause + impact + reproduction | Yes |

A WAF pass is not a vulnerability. A `200` is not execution. A reflection is not
XSS unless it executes in the relevant context. A time delay is not SQLi unless
it is repeatable and distinguishable from network variance.

## 7. Payload metadata schema

Every entry in `~/.config/opencode/payload-library/<category>/payloads.md` uses:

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

The ID is stable and is recorded in `testing/execution-log.md` and candidate JSON.

## 8. Library layout

```text
payload-library/
├── xss/
├── sqli/
├── ssrf/
├── lfi/
├── rce/
├── ssti/
├── jwt/
├── authentication/
├── authorization/
├── api/
├── file-upload/
└── payload-notes/
    ├── context-analysis.md
    ├── mutation-engine.md
    ├── waf-analysis.md
    ├── validation-standard.md
    ├── selection-matrix.md
    └── research-sources.md
```

## 9. Safety constraints by class

- **XSS:** `alert(1)`/console only; no cookie theft, keylogging, defacement, or
  real-user stored payloads.
- **SQLi:** error/boolean/time/union marker only; no dump, file read/write, OS
  shell, or database modification. Time delay max 3 seconds.
- **SSRF:** controlled collaborator only; no cloud metadata, internal secrets,
  or internal network scanning.
- **LFI:** benign file only; no credentials, secrets, or production config.
- **RCE:** non-destructive marker (`echo`, arithmetic) only; no reverse shell,
  webshell, persistence, or data access.
- **JWT:** researcher-controlled test identity only; no real-account takeover.
- **API:** two test accounts only; no real-user data, no production privilege
  escalation.
- **File upload:** benign marker file only; no malware, webshell, or executable
  payload.

## 10. How agents use this engine

- `web-security` loads the relevant category only when a hypothesis matches.
- `api-security` loads API/authz/JWT categories only when the surface matches.
- `validation` re-tests the selected payload and requires sink/behavior proof.
- `report-writer` quotes the payload ID and the evidence, not the entire library.

Do not load all categories. Do not paste the library into reports. The library is
a reasoning aid, not a scanner configuration.
