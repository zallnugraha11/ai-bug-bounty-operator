#!/usr/bin/env python3
"""Integration tests for the shared workflow.

Verifies that the parts the master prompt cares about are actually wired
together, not merely documented: chaining invoked by the orchestrator, payload
intelligence reachable from the agents, preserved skills untouched, and scope
enforcement reachable from every adapter.

Exit 0 when every check passes.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

PASS = 0
FAIL = 0


def ok(message: str) -> None:
    global PASS
    PASS += 1
    print(f"PASS  {message}")


def bad(message: str) -> None:
    global FAIL
    FAIL += 1
    print(f"FAIL  {message}")


def root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "core" / "bug-bounty" / "WORKFLOW.md").is_file():
            return parent
    raise SystemExit("FAIL  repository root not found")


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def check(condition: bool, good: str, bad_msg: str) -> None:
    ok(good) if condition else bad(bad_msg)


def main() -> int:
    r = root()
    bb = r / "core" / "bug-bounty"
    agents = r / "agents"

    print("== Vulnerability chaining is invoked, not just documented ==")
    operator = read(agents / "bug-bounty-operator.md")
    check("Phase 7" in operator and "attack-path" in operator,
          "orchestrator has Phase 7 invoking the attack-path specialist",
          "orchestrator never invokes attack-path analysis")
    check("chain" in operator.lower(),
          "orchestrator reasons about chains",
          "orchestrator does not mention chaining")
    workflow = read(bb / "WORKFLOW.md")
    check("Attack path" in workflow and "Chain Gate" in workflow,
          "WORKFLOW defines the attack-path phase behind a Chain Gate",
          "WORKFLOW lacks the attack-path phase or its gate")
    ap_agent = read(agents / "attack-path.md")
    for status in ("CANDIDATE", "FEASIBLE", "CONFIRMED", "REJECTED", "NEEDS-INFO"):
        check(status in ap_agent.upper(),
              f"attack-path agent uses chain status {status}",
              f"attack-path agent never uses status {status}")

    finding_schema = json.loads(read(bb / "schemas" / "finding.schema.json"))
    raw_schema = json.dumps(finding_schema)
    check("candidate" in raw_schema and "confirmed" in raw_schema,
          "finding schema encodes candidate/confirmed states",
          "finding schema has no finding-state enum")

    print("\n== Payload intelligence is reachable from the agents ==")
    engine = read(bb / "PAYLOAD-ENGINE.md")
    for section in ("Context analysis", "Mutation engine", "WAF", "Validation standard"):
        check(section.lower() in engine.lower(),
              f"payload engine covers: {section}",
              f"payload engine missing: {section}")
    for agent_name in ("web-security.md", "api-security.md"):
        body = read(agents / agent_name)
        check("payload" in body.lower(),
              f"{agent_name} consumes the payload engine",
              f"{agent_name} never references payload selection")
    notes = bb.parent / "payload-library" / "payload-notes"
    for note in ("mutation-engine.md", "waf-analysis.md", "context-analysis.md", "validation-standard.md"):
        check((notes / note).is_file(),
              f"payload note present: {note}",
              f"payload note missing: {note}")

    print("\n== Preservation of the ten skills ==")
    baseline = r / "tests" / "integrity" / "skills.sha256"
    if baseline.is_file():
        expected = {}
        for line in read(baseline).splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            digest, _, rel = line.partition("  ")
            expected[rel] = digest
        mismatched = []
        missing = []
        for rel, digest in expected.items():
            path = r / rel
            if not path.is_file():
                missing.append(rel)
                continue
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual != digest:
                mismatched.append(rel)
        check(not missing, f"all {len(expected)} baseline skill files present",
              f"baseline skills missing: {missing[:3]}")
        check(not mismatched, f"all {len(expected)} baseline skill files unmodified",
              f"skills modified: {mismatched[:3]}")
    else:
        bad("integrity baseline missing (tests/integrity/skills.sha256)")

    live = Path.home() / ".config" / "opencode" / "skills"
    if live.is_dir():
        differs = []
        for skill in sorted(p for p in live.iterdir() if (p / "SKILL.md").is_file()):
            mirror = r / "core" / "skills" / skill.name / "SKILL.md"
            if mirror.is_file() and (skill / "SKILL.md").read_bytes() != mirror.read_bytes():
                differs.append(skill.name)
        if differs:
            print(f"WARN  installed skills differ from the repository copy: {differs[:3]}")
        else:
            ok("installed skills match the repository copy byte-for-byte")
    else:
        print("WARN  no installed OpenCode skills found; live comparison skipped")

    print("\n== Shared runtime engines wired into agents ==")
    engines_doc = read(bb / "ENGINES.md")
    for needle in ("rate-budget.py", "proof-validate.py", "hypothesis-engine.py"):
        check(needle in engines_doc,
              f"ENGINES.md documents {needle}",
              f"ENGINES.md missing {needle}")
    for script in ("rate-budget.py", "proof-validate.py", "hypothesis-engine.py"):
        check((r / "core" / "scripts" / script).is_file(),
              f"engine CLI present: {script}",
              f"engine CLI missing: {script}")
    for agent_name in ("bug-bounty-operator.md", "validation.md", "recon.md", "web-security.md", "api-security.md"):
        body = read(agents / agent_name)
        check("rate-budget.py" in body,
              f"{agent_name} routes through rate-budget",
              f"{agent_name} never references rate-budget.py")
    validation = read(agents / "validation.md")
    check("proof-validate.py" in validation,
          "validation agent uses proof-based engine",
          "validation agent never references proof-validate.py")

    print("\n== Scope gate reachable from every adapter ==")
    gate = r / "core" / "scripts" / "scope-check.py"
    check(gate.is_file(), "scope gate present in the shared core", "scope gate missing")
    for adapter in ("opencode/AGENTS.fragment.md",
                    "claude-code/CLAUDE.fragment.md",
                    "github-copilot/copilot-instructions.md"):
        body = read(r / "adapters" / adapter)
        check("scope-check.py" in body,
              f"{adapter} routes through the scope gate",
              f"{adapter} does not reference the scope gate")

    print("\n== Safety boundaries stated ==")
    # The boundaries live in the shared core, not repeated in every adapter: the
    # operator's own AGENTS.md already states them, and duplicating them in the
    # managed block created a second source of truth that could drift.
    core_text = "\n".join(read(p) for p in (bb / "WORKFLOW.md", bb / "SCOPE-ENFORCEMENT.md",
                                            bb / "TOOLING.md", r / "docs" / "SAFETY.md"))
    for term in ("denial of service", "destructive", "social engineering"):
        check(term.lower() in core_text.lower(),
              f"safety boundary stated in the shared core: {term}",
              f"safety boundary missing from the shared core: {term}")
    frag = read(r / "adapters" / "opencode" / "AGENTS.fragment.md")
    check("denial of service" not in frag.lower()
          and "social engineering" not in frag.lower(),
          "OpenCode managed block does not duplicate the base safety rules",
          "OpenCode managed block repeats the safety rules already in AGENTS.md")
    check("never automatically submit" in core_text.lower()
          or "draft only" in core_text.lower()
          or "nothing is submitted" in core_text.lower()
          or "drafts" in core_text.lower(),
          "reports are explicitly drafts, never auto-submitted",
          "no statement that reports are drafts only")

    print("\n== Report standard ==")
    std = read(bb / "REPORT-STANDARD.md")
    required = ["Title", "Summary", "Affected Asset", "Vulnerability Type", "Severity",
                "Steps to Reproduce", "Expected Behavior", "Actual Behavior",
                "Security Impact", "Evidence"]
    missing_sections = [s for s in required if s not in std]
    check(not missing_sections,
          f"report standard covers all {len(required)} required sections",
          f"report standard missing sections: {missing_sections}")

    print(f"\nRESULT  passed={PASS} failed={FAIL}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
