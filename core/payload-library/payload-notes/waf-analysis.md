# WAF and Filtering Analysis

A WAF is a signal, not a finish line. The goal is to determine whether a payload
reaches the application sink, not to "beat" the WAF.

## 1. Identify filtering

Look for:

- a sudden generic block page;
- a change in status (`403`, `406`, `429`, `503`);
- a vendor header or cookie;
- a response body that differs from the app's normal error;
- truncated or normalized input;
- timing differences;
- silent removal of characters.

## 2. Compare semantically equivalent requests

Use the same intent with different representations:

```text
baseline:  ' AND 1=1-- -
encoded:   %27%20AND%201=1--%20-
comment:   '/**/AND/**/1=1-- -
case:      ' aNd 1=1-- -
```

Record which representation is blocked, normalized, or passed through.

## 3. Infer the normalization order

Questions:

- Does the filter decode once or repeatedly?
- Does it normalize Unicode before or after matching?
- Does it inspect the raw body or the parsed parameter?
- Does it validate the first value while the app uses the last?
- Does the CDN inspect a different representation than the origin?

## 4. Test a small, reasoned set

- URL encoding, double encoding;
- HTML entities;
- case and whitespace;
- SQL comments / alternate syntax;
- duplicate parameters;
- content-type switching;
- method/path variations.

Do not send a large mutation list. Do not raise the request rate. Do not rotate
IPs or headers to evade a block.

## 5. Confirm sink reachability

A payload that passes the WAF is not a finding. Confirm:

- the input reached the application logic (not a cached block page);
- the sink processed it;
- the tested behavior occurred;
- the result is reproducible.

If you cannot confirm sink reachability, record the result as inconclusive.

## 6. Stop conditions

- The WAF blocks all safe variants and the policy does not allow further testing.
- The only way forward is high-volume brute force or rate evasion.
- The test would affect real users or production data.
- The program prohibits WAF-bypass testing.

Stop and document. Do not improvise around a control that is protecting real users.
