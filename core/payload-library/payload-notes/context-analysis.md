# Context Analysis

Before selecting a payload, identify the input's path from request to sink.

## Request-side questions

- Where does the input enter: query, path, JSON key, form field, multipart,
  header, cookie, fragment?
- What Content-Type does the endpoint accept?
- Is the value scalar, array, object, or nested?
- Is there a schema, allowlist, regex, length limit, or type check?
- Is the request authenticated? Which role/tenant?
- Is there a WAF, CDN, or API gateway?
- What does a benign baseline response look like?

## Response-side questions

- Is the input reflected? Where exactly?
- Is it HTML-encoded, attribute-encoded, JS-escaped, URL-encoded, or raw?
- Is it normalized (trimmed, lowercased, decoded, collapsed)?
- Is it truncated? At what length?
- Does the response differ in status, length, timing, headers, or body?
- Is there a server-side error that reveals the parser/DBMS/framework?
- Is the behavior deterministic across repeated requests?

## Sink identification

| Sink | Typical context | First safe probe |
| --- | --- | --- |
| HTML body | Reflected/stored content | `<b>marker</b>` |
| HTML attribute | `value="..."` | `"` + benign attribute |
| JavaScript string | `<script>var x='...'` | `';` + arithmetic |
| URL/href | `<a href="...">` | `https://example.test/` |
| DOM | `innerHTML`, `location.hash` | `#<b>marker</b>` |
| SQL | Query/filter/sort | `'` then boolean pair |
| NoSQL | JSON query | `{"$ne":null}` on test record |
| Template | `{{ }}`, `${ }`, `<% %>` | `{{7*7}}` |
| File path | Include/read/export | `../../../../etc/hostname` |
| Shell | Command argument | `;echo MARKER;` |
| URL fetch | Webhook/import/image | OAST collaborator |
| JWT | Token header/claims | Decode, then test one claim |
| Upload | Multipart file | Benign marker file |

## Rules

- Do not choose a payload until the context is known.
- If two contexts are possible, use one discriminating probe, not a payload list.
- Do not assume the backend from the frontend framework alone.
- Do not assume a WAF from a single block page.
- Record the baseline before the probe.
