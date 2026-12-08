# Mutation Engine

Mutations are only useful when they target an observed parser or filter behavior.
Do not mutate blindly.

## Mutation families

| Family | Examples | Use when |
| --- | --- | --- |
| URL encoding | `%3C`, `%22`, `%27`, `%00` | The value is URL-decoded before the sink |
| Double encoding | `%253C`, `%2522` | The app decodes once, then a downstream component decodes again |
| Unicode | `\u003c`, full-width, overlong | The filter checks ASCII but the sink interprets Unicode |
| HTML entities | `&#x3C;`, `&lt;`, `&#60;` | The filter blocks `<` but the browser decodes entities |
| Case | `ScRiPt`, `SeLeCt` | The filter is case-sensitive but the parser is not |
| Whitespace | tabs, newlines, `/**/` | The filter matches exact token sequences |
| SQL comments | `-- -`, `#`, `/* */` | The query appends a clause or filters spaces |
| Duplicate parameters | `id=1&id=2` | The parser takes the first/last value differently |
| JSON structure | nested objects, arrays, duplicate keys | The validator and the business logic parse differently |
| Content-Type | JSON ↔ form ↔ XML ↔ multipart | Different parsers apply different validation |
| Method | GET/POST/PUT/PATCH, override header | The route authorization differs by method |
| Path | trailing slash, encoded slash, `..;/` | The router normalizes differently from the authorizer |
| Header | `X-Forwarded-For`, `X-Original-URL` | The backend trusts a proxy header |

## Rules

1. One mutation per request.
2. Keep the semantic goal constant; change only the representation.
3. Compare with the unmutated baseline and with a negative control.
4. Stop after the mechanism is proven.
5. Record which mutation was used and why.
6. Do not brute force a WAF with a mutation list.
7. Do not treat a 200, a reflection, or a missing error as proof.

## Examples

SQLi token filter:

```text
' AND 1=1-- -
'/**/AND/**/1=1-- -
' AND 1=1%23
```

XSS angle-bracket filter:

```text
<img src=x onerror=alert(1)>
%3Cimg src=x onerror=alert(1)%3E
&lt;img src=x onerror=alert(1)&gt;
```

IDOR parameter pollution:

```text
?user_id=TEST_A&user_id=TEST_B
{"user_id":"TEST_A","user_id":"TEST_B"}
```

Only use the mutation that matches the observed filter. If the filter is unknown,
make one observation request first.
