# Program Workspace Template

Copy this directory with:

```bash
~/.bug-bounty-operator/core/scripts/new-program.sh <program-slug>
```

Do not fill this `_template` directory with real program data. It is the scaffold.

## Phase order

1. **Scope** — `program-intelligence` writes `scope/program-intelligence.json`,
   `in-scope.txt`, `out-of-scope.txt`, `policy.md`.
2. **Recon** — `recon` writes `recon/*`.
3. **Attack surface** — orchestrator writes `attack-surface/attack-surface.md`.
4. **Hypotheses** — orchestrator writes `testing/hypotheses.md`.
5. **Testing** — `web-security` and/or `api-security` write candidates.
6. **Validation** — `validation` writes `testing/validation.md` and evidence.
7. **Attack paths** — `attack-path` writes `findings/attack-paths/*`.
8. **Reports** — `report-writer` writes `reports/*`.

## Before active testing

- [ ] `scope/program-intelligence.json` validates against the schema.
- [ ] `in-scope.txt` and `out-of-scope.txt` are consistent.
- [ ] The policy's prohibited techniques are recorded.
- [ ] Rate limits are recorded (or conservative defaults are set).
- [ ] Test accounts are available if required.
- [ ] `workspace.json` has `active_testing_allowed: true` only after the above.

## File conventions

- Finding ID: `F-<UTC timestamp>-<short-slug>`.
- Attack path ID: `AP-<UTC timestamp>-<short-slug>`.
- Evidence: `evidence/<finding-id>/`.
- Report: `reports/<finding-id>-hackerone.md`.
- Execution log: append only; UTC ISO-8601.
- Never overwrite a previous program's files.

## Evidence hygiene

- Sanitize cookies, `Set-Cookie`, `Authorization`, API keys, CSRF tokens.
- Mask third-party PII.
- Keep the minimum proof.
- Record SHA-256 hashes in `manifest.json`.
- Never store live credentials.

## Reports

- Only `confirmed` findings.
- Use the 14-section HackerOne format.
- Draft only; never submit automatically.
- Mark incomplete reports `DRAFT — NOT READY`.

## Safety

Read `~/.config/opencode/bug-bounty/SCOPE-ENFORCEMENT.md` before testing. If the
policy is unreadable, stop.
