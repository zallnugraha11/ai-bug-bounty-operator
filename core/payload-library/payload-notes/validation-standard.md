# Validation Standard

A payload is not a finding. A finding requires a reproducible root cause and a
demonstrated security impact.

## Evidence ladder

| Stage | Question | Evidence |
| --- | --- | --- |
| Sent | Did the request leave the client? | Request capture |
| Received | Did the server accept it? | Status/headers |
| Processed | Did the application logic receive it? | Behavioral difference |
| Reached sink | Did it reach the dangerous operation? | Error/timing/reflection/state |
| Triggered | Did the tested behavior occur? | Marker, callback, object access |
| Confirmed | Is the root cause + impact reproducible? | Baseline + attack + repeat |

Do not skip from "received" to "confirmed".

## Minimum proof by class

| Class | Minimum proof | Do not do |
| --- | --- | --- |
| XSS | Script executes in the origin | Steal cookies, keylog, deface |
| SQLi | Boolean/time/union marker | Dump data, read/write files, OS shell |
| SSRF | One controlled OAST callback | Cloud metadata, internal scan |
| LFI | One benign file | Read secrets/config |
| RCE | `echo`/arithmetic marker | Reverse shell, webshell, persistence |
| SSTI | Arithmetic result | Object traversal, RCE |
| JWT | Forged test token accepted | Real-account takeover |
| IDOR/BOLA | Second test account's object | Enumerate real users |
| Mass assignment | Test object field changed | Real privilege escalation |
| File upload | Benign file stored/served | Malware, webshell, execution |
| Business logic | Smallest test-account difference | Real money/inventory impact |

## False-positive checks

- Repeat the request; is it deterministic?
- Compare with a baseline and a negative control.
- Rule out caching/CDN variance.
- Rule out a shared test fixture or admin test account.
- Rule out client-side-only behavior.
- Rule out a scanner artifact (generic error, expected redirect, missing header).
- Confirm the server-side root cause, not just a response difference.
- Check whether the program excludes this vulnerability class.

## Confidence

- **High:** deterministic reproduction, clear root cause, demonstrated impact.
- **Medium:** reproducible but impact depends on a condition, or evidence is partial.
- **Low:** single observation, environmental dependency, or unresolved ambiguity.

Only high/medium confidence should proceed to a report draft. Low confidence goes
to `needs-info` or is rejected.

## Evidence hygiene

- Sanitize cookies, tokens, API keys, CSRF values.
- Mask third-party PII.
- Keep the minimum request/response.
- Record SHA-256 hashes in `manifest.json`.
- Never store live credentials.
