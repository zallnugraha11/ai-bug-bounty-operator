# HackerOne Report Standard

Reports are written for a triager who has limited time and needs to reproduce the
issue without guessing. Every claim must map to evidence.

## Required body sections

1. **Title**
2. **Summary**
3. **Affected Asset**
4. **Vulnerability Type**
5. **Severity**
6. **CVSS Vector** (if defensible)
7. **Description**
8. **Preconditions**
9. **Steps to Reproduce**
10. **Expected Behavior**
11. **Actual Behavior**
12. **Security Impact**
13. **Evidence**
14. **Recommended Remediation**

Use `~/.config/opencode/bug-bounty/templates/hackerone-report.md`.

## Title

- Specific, technical, searchable.
- Include the class and the affected object/function.
- Good: `IDOR in invoice API allows cross-tenant read access`.
- Bad: `Critical vulnerability!!!`, `Security issue`, `Account takeover` (without
  the mechanism).

## Summary

2–4 sentences:

- what is broken;
- where;
- who can exploit it;
- what the demonstrated impact is.

Do not speculate beyond the evidence.

## Affected Asset

- Exact in-scope asset and endpoint.
- Method.
- Do not list out-of-scope assets.
- If the finding affects multiple assets, list the minimum reproducible set.

## Vulnerability Type

- Class name and CWE where accurate.
- If the CWE is uncertain, say "tentative".
- Do not use a CWE that overstates the issue.

## Severity and CVSS

- Use the program's scale if it differs from CVSS.
- Otherwise use CVSS v3.1 base severity.
- Compute with:

  ```bash
  python3 ~/.bug-bounty-operator/core/scripts/cvss.py '<vector>' --json
  ```

- Explain each metric.
- If a metric depends on an unproven precondition, mark the vector as an estimate.
- Do not inflate severity because the program pays more.

## Description

- Component, trust boundary, root cause.
- Separate observed facts from inference.
- Include the vulnerable behavior, not a narrative about the scanner.

## Preconditions

- Account type, role, authentication, feature flag, configuration, user
  interaction.
- State clearly when a researcher-controlled account is required.

## Steps to Reproduce

- Numbered, deterministic, minimal.
- Exact URLs, methods, headers (sanitized), and payloads.
- Include the control request and the attack request.
- Use placeholders for cookies/tokens.
- Do not include live credentials.

## Expected vs Actual

- Expected: the correct behavior.
- Actual: status code and relevant response fragment.
- Keep the response fragment minimal but sufficient.

## Security Impact

- Who can do what, to whose data, with what business consequence.
- Use demonstrated impact only.
- For a chain, explain each step and why it is necessary.
- If the impact requires a condition you did not prove, say so.

## Evidence

- Link to `evidence/<finding-id>/manifest.json`.
- List each file and what it proves.
- Confirm redaction of cookies, tokens, and PII.
- Do not attach a full HAR unless it is sanitized.

## Recommended Remediation

- Specific and proportionate.
- Prefer server-side authorization, parameterized queries, output encoding,
  allowlists, and least privilege.
- Include a verification step.
- Do not recommend "disable the feature" as the only fix unless that is genuinely
  the correct mitigation.

## HackerOne platform fields

When the draft is eventually entered into HackerOne, the platform form also asks
for:

- Title
- Severity
- Weakness (CWE)
- Asset
- CVSS vector
- Impact
- Reproduction steps
- Attachments

Keep the Markdown body aligned with those fields. Do not duplicate the entire
report in the platform summary.

## Quality gate

- [ ] Finding status is `confirmed`.
- [ ] Asset is in scope.
- [ ] Reproduction is minimal and deterministic.
- [ ] Every claim maps to evidence.
- [ ] No live secrets, cookies, tokens, or third-party PII.
- [ ] CVSS matches the described impact.
- [ ] The 14 sections are present in order.
- [ ] The report is marked as a draft.
- [ ] Nothing was submitted automatically.

If any item fails, mark the report `DRAFT — NOT READY` and state what is missing.

## Anti-patterns

- Pasting raw scanner output as the PoC.
- Claiming "account takeover" without taking over a test account.
- Claiming "RCE" without a non-destructive execution proof.
- Claiming "critical" because a header is missing.
- Reporting a self-XSS as stored XSS.
- Reporting a WAF pass as exploitation.
- Including real user data to "prove" impact.
- Writing a novel instead of the minimum reproducible steps.
- Submitting before validation.
