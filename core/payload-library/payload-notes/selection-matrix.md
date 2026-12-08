# Payload Selection Matrix

Use this table only after identifying the context. It is a starting point, not an
excuse to test every row.

| Surface/context | Class | First probe | Proof | Library |
| --- | --- | --- | --- | --- |
| HTML body reflection | XSS | `<b>marker</b>` | Script executes | `xss/` |
| HTML attribute | XSS | `"` breakout | Event fires | `xss/` |
| JS string | XSS | `';alert(1);//` | Script executes | `xss/` |
| URL/href | XSS | `javascript:alert(1)` | Navigation executes | `xss/` |
| DOM sink | XSS | `#<img src=x onerror=alert(1)>` | DOM execution | `xss/` |
| SQL string | SQLi | `'` | Error/boolean/time | `sqli/` |
| Numeric SQL | SQLi | `1 AND 1=1` vs `1 AND 1=2` | Boolean difference | `sqli/` |
| JSON auth query | NoSQLi | `{"$ne":null}` | Test-record auth difference | `sqli/` |
| URL fetch | SSRF | OAST URL | Callback | `ssrf/` |
| File path | LFI | `../../../../etc/hostname` | Benign file | `lfi/` |
| Template | SSTI | `{{7*7}}` | `49` | `ssti/` |
| Shell command | RCE | `;echo MARKER_49;` | Marker | `rce/` |
| JWT | Crypto | Decode + `alg:none` test | Forged test token accepted | `jwt/` |
| Object ID | IDOR/BOLA | Second account's ID | Cross-account object | `authorization/` |
| Admin route | BFLA | Low-priv request | Privileged test action | `authorization/` |
| Profile update | Mass assignment | `{"is_admin":true}` | Test field changed | `api/` |
| Upload | File upload | Benign `.txt` | Stored/served | `file-upload/` |
| Session | Auth | Cookie rotation check | Fixation/invalidation | `authentication/` |
| Reset flow | Auth | Token reuse | Second reset succeeds | `authentication/` |

## Preconditions checklist

- [ ] In-scope asset and scope-check pass.
- [ ] Allowed vulnerability class.
- [ ] Allowed technique (automation, brute force, upload, rate limit).
- [ ] Test account/object available.
- [ ] Baseline captured.
- [ ] Context identified.
- [ ] Payload rationale written down.
- [ ] Validation method defined.
- [ ] Stop condition defined.

If a box is unchecked, do not send the payload.
