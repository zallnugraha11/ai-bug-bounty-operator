#!/usr/bin/env python3
"""Validate the local Autonomous Bug Bounty Operator configuration.

Read-only checks. It never contacts a target, never scans, and never submits
anything. Exit code 0 means all hard checks passed.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

CONFIG = Path.home() / ".config" / "opencode"
AGENTS_DIR = CONFIG / "agents"
SKILLS_DIR = CONFIG / "skills"
SKILL_COMPAT_DIR = CONFIG / "skill"
PAYLOAD_DIR = CONFIG / "payload-library"
BUG_BOUNTY_DIR = CONFIG / "bug-bounty"
WORKSPACE = Path.home() / "Documents" / "hunt" / "hackerone"

EXPECTED_AGENTS = {
    "bug-bounty-operator": {
        "mode": "primary",
        "skills": ["application-model-builder"],
        "subagents": [
            "program-intelligence",
            "recon",
            "web-security",
            "api-security",
            "attack-path",
            "validation",
            "report-writer",
        ],
    },
    "program-intelligence": {"mode": "subagent", "skills": [], "subagents": []},
    "recon": {
        "mode": "subagent",
        "skills": ["domain-scoped-hunting", "hunt-subdomain"],
        "subagents": [],
    },
    "web-security": {
        "mode": "subagent",
        "skills": ["hunt-business-logic", "hunt-sqli", "hunt-jwt-crypto"],
        "subagents": [],
    },
    "api-security": {
        "mode": "subagent",
        "skills": ["hunt-api-misconfig", "hunt-jwt-crypto", "hunt-shadow-api"],
        "subagents": [],
    },
    "attack-path": {
        "mode": "subagent",
        "skills": ["attack-path-builder"],
        "subagents": [],
    },
    "validation": {
        "mode": "subagent",
        "skills": ["evidence-hygiene"],
        "subagents": [],
    },
    "report-writer": {
        "mode": "subagent",
        "skills": ["evidence-hygiene"],
        "subagents": [],
    },
}

DEPRECATED_FIELDS = {"temperature", "top_p", "prompt", "permission", "tools", "disable", "maxSteps"}
PAYLOAD_CATEGORIES = [
    "xss",
    "sqli",
    "ssrf",
    "lfi",
    "rce",
    "ssti",
    "jwt",
    "authentication",
    "authorization",
    "api",
    "file-upload",
]
PAYLOAD_NOTES = [
    "context-analysis.md",
    "mutation-engine.md",
    "waf-analysis.md",
    "validation-standard.md",
    "selection-matrix.md",
    "research-sources.md",
]

passes: list[str] = []
warnings: list[str] = []
failures: list[str] = []


def ok(message: str) -> None:
    passes.append(message)
    print(f"PASS  {message}")


def warn(message: str) -> None:
    warnings.append(message)
    print(f"WARN  {message}")


def fail(message: str) -> None:
    failures.append(message)
    print(f"FAIL  {message}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_frontmatter(path: Path) -> tuple[dict, str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    match = re.match(r"^---\r?\n(.*?)\r?\n---\r?\n?(.*)$", text, re.S)
    if not match:
        raise ValueError("missing YAML frontmatter")
    data = yaml.safe_load(match.group(1))
    if not isinstance(data, dict):
        raise ValueError("frontmatter is not a mapping")
    return data, match.group(2)


def effective_permission(rules: list[dict], action: str, resource: str) -> str:
    effect = "deny"
    for rule in rules or []:
        if not isinstance(rule, dict):
            continue
        rule_action = str(rule.get("action", ""))
        rule_resource = str(rule.get("resource", ""))
        if fnmatch.fnmatchcase(action, rule_action) and fnmatch.fnmatchcase(resource, rule_resource):
            effect = str(rule.get("effect", "deny"))
    return effect


def check_agents() -> None:
    if not AGENTS_DIR.is_dir():
        fail(f"agents directory missing: {AGENTS_DIR}")
        return
    ok(f"agents directory exists: {AGENTS_DIR}")

    found: dict[str, dict] = {}
    for path in sorted(AGENTS_DIR.glob("*.md")):
        agent_id = path.stem
        try:
            meta, body = parse_frontmatter(path)
        except Exception as exc:  # noqa: BLE001
            fail(f"{path.name}: invalid frontmatter: {exc}")
            continue

        found[agent_id] = {"meta": meta, "body": body, "path": path}
        deprecated = sorted(DEPRECATED_FIELDS.intersection(meta.keys()))
        if deprecated:
            fail(f"{agent_id}: deprecated V1 fields present: {', '.join(deprecated)}")
        if not meta.get("description"):
            fail(f"{agent_id}: missing description")
        if meta.get("mode") not in ("primary", "subagent", "all"):
            fail(f"{agent_id}: invalid or missing mode: {meta.get('mode')!r}")
        rules = meta.get("permissions")
        if not isinstance(rules, list) or not rules:
            fail(f"{agent_id}: permissions must be a non-empty list")
            continue
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                fail(f"{agent_id}: permission #{index} is not a mapping")
                continue
            if not {"action", "resource", "effect"}.issubset(rule.keys()):
                fail(f"{agent_id}: permission #{index} missing action/resource/effect")
            if rule.get("effect") not in ("allow", "ask", "deny"):
                fail(f"{agent_id}: permission #{index} has invalid effect {rule.get('effect')!r}")
        if len(body.strip()) < 500:
            fail(f"{agent_id}: system prompt looks too short ({len(body.strip())} chars)")

    for agent_id, expected in EXPECTED_AGENTS.items():
        if agent_id not in found:
            fail(f"expected agent missing: {agent_id}")
            continue
        meta = found[agent_id]["meta"]
        if meta.get("mode") != expected["mode"]:
            fail(f"{agent_id}: mode is {meta.get('mode')!r}, expected {expected['mode']!r}")
        rules = meta.get("permissions", [])
        for skill in expected["skills"]:
            if effective_permission(rules, "skill", skill) != "allow":
                fail(f"{agent_id}: skill {skill} is not allowed")
        for subagent in expected["subagents"]:
            if effective_permission(rules, "subagent", subagent) != "allow":
                fail(f"{agent_id}: subagent {subagent} is not allowed")
        if agent_id == "bug-bounty-operator":
            if effective_permission(rules, "subagent", "general") != "deny":
                warn("orchestrator can launch the general subagent; expected deny")
            if effective_permission(rules, "skill", "morning") != "deny":
                warn("orchestrator can load an unrelated skill (morning); expected deny")

    for agent_id in found:
        if agent_id not in EXPECTED_AGENTS:
            warn(f"unexpected extra agent present: {agent_id}")

    if not failures:
        ok(f"{len(EXPECTED_AGENTS)} expected agents parsed with V2 fields")


def check_skills() -> None:
    for path in (SKILLS_DIR, SKILL_COMPAT_DIR):
        if path.is_dir():
            ok(f"skill directory exists: {path}")
        else:
            warn(f"skill directory missing: {path}")

    expected_skills = sorted({skill for agent in EXPECTED_AGENTS.values() for skill in agent["skills"]})
    for skill in expected_skills:
        candidates = [SKILLS_DIR / skill / "SKILL.md", SKILL_COMPAT_DIR / skill / "SKILL.md"]
        if any(path.is_file() for path in candidates):
            ok(f"skill present: {skill}")
        else:
            fail(f"skill missing: {skill}")

    baseline_file = CONFIG / "backups" / "LATEST"
    if baseline_file.is_file():
        baseline_dir = Path(baseline_file.read_text(encoding="utf-8").strip())
        checksum_file = baseline_dir / "skills.sha256"
        if checksum_file.is_file():
            mismatches = 0
            checked = 0
            for line in checksum_file.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                digest, _, raw_path = line.partition("  ")
                path = Path(raw_path)
                if not path.is_file():
                    mismatches += 1
                    fail(f"skill file disappeared since backup: {path}")
                    continue
                checked += 1
                if sha256(path) != digest:
                    mismatches += 1
                    fail(f"skill file changed since backup: {path}")
            if mismatches == 0:
                ok(f"{checked} existing skill files match the pre-change checksum baseline")
        else:
            warn("baseline checksum file not found")
    else:
        warn("no backup baseline marker found")


def check_payload_library() -> None:
    if not PAYLOAD_DIR.is_dir():
        fail(f"payload library missing: {PAYLOAD_DIR}")
        return
    ok(f"payload library exists: {PAYLOAD_DIR}")

    for category in PAYLOAD_CATEGORIES:
        path = PAYLOAD_DIR / category / "payloads.md"
        if not path.is_file():
            fail(f"payload category missing: {path}")
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        entries = re.findall(r"^###\s+([A-Z]+-\d{3})\b", text, re.M)
        if len(entries) < 2:
            fail(f"{category}: expected at least 2 metadata entries, found {len(entries)}")
        else:
            ok(f"payload category {category}: {len(entries)} entries")

    for note in PAYLOAD_NOTES:
        path = PAYLOAD_DIR / "payload-notes" / note
        if path.is_file():
            ok(f"payload note present: {note}")
        else:
            fail(f"payload note missing: {note}")


def check_schemas_and_templates() -> None:
    schema_dir = BUG_BOUNTY_DIR / "schemas"
    for name in ("program-intelligence.schema.json", "hackerone-program.schema.json", "finding.schema.json", "evidence-manifest.schema.json"):
        path = schema_dir / name
        if not path.is_file():
            fail(f"schema missing: {path}")
            continue
        try:
            json.loads(path.read_text(encoding="utf-8"))
            ok(f"schema parses: {name}")
        except json.JSONDecodeError as exc:
            fail(f"schema invalid JSON: {name}: {exc}")

    template_dir = BUG_BOUNTY_DIR / "templates"
    for name in ("hackerone-report.md", "finding.json", "evidence-manifest.json"):
        path = template_dir / name
        if path.is_file():
            ok(f"template present: {name}")
        else:
            fail(f"template missing: {path}")

    for name in ("WORKFLOW.md", "SCOPE-ENFORCEMENT.md", "TOOLING.md", "PAYLOAD-ENGINE.md", "REPORT-STANDARD.md"):
        path = BUG_BOUNTY_DIR / name
        if path.is_file():
            ok(f"documentation present: {name}")
        else:
            fail(f"documentation missing: {path}")


def check_workspace() -> None:
    if not WORKSPACE.is_dir():
        fail(f"workspace missing: {WORKSPACE}")
        return
    ok(f"workspace exists: {WORKSPACE}")

    for relative in (
        "_template/scope",
        "_template/recon",
        "_template/attack-surface",
        "_template/testing",
        "_template/evidence",
        "_template/findings",
        "_template/reports",
    ):
        path = WORKSPACE / relative
        if path.is_dir():
            ok(f"workspace template directory: {relative}")
        else:
            fail(f"workspace template directory missing: {relative}")

    for name in ("new-program.sh", "scope-check.py", "cvss.py"):
        path = WORKSPACE / "bin" / name
        if path.is_file() and os.access(path, os.X_OK):
            ok(f"helper executable: bin/{name}")
        else:
            fail(f"helper missing or not executable: bin/{name}")


def check_runtime() -> None:
    try:
        result = subprocess.run(
            ["opencode", "debug", "agents"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode != 0:
            warn(f"opencode debug agents exited {result.returncode}")
            return
        agents = json.loads(result.stdout)
        ids = {agent.get("id") for agent in agents if isinstance(agent, dict)}
        missing = sorted(set(EXPECTED_AGENTS) - ids)
        if missing:
            fail("OpenCode runtime does not discover: " + ", ".join(missing))
        else:
            ok(f"OpenCode runtime discovers all {len(EXPECTED_AGENTS)} bug-bounty agents")
    except Exception as exc:  # noqa: BLE001
        warn(f"could not query OpenCode runtime: {exc}")

    try:
        result = subprocess.run(
            ["opencode", "mcp", "list"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        text = result.stdout + result.stderr
        if "hexstrike-ai" in text and "connected" in text.lower():
            ok("HexStrike MCP is connected")
        elif "hexstrike-ai" in text:
            warn("HexStrike MCP is configured but not reported connected")
        else:
            warn("HexStrike MCP not found in opencode mcp list")
    except Exception as exc:  # noqa: BLE001
        warn(f"could not query MCP status: {exc}")


def main() -> int:
    print("== Autonomous Bug Bounty Operator validation ==\n")
    check_agents()
    print()
    check_skills()
    print()
    check_payload_library()
    print()
    check_schemas_and_templates()
    print()
    check_workspace()
    print()
    check_runtime()
    print("\n== Summary ==")
    print(f"PASS: {len(passes)}  WARN: {len(warnings)}  FAIL: {len(failures)}")
    if failures:
        print("\nHard failures:")
        for item in failures:
            print(f"  - {item}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
