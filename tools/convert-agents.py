#!/usr/bin/env python3
"""Convert shared-core agent definitions into Claude Code subagent files.

OpenCode agent frontmatter uses keys Claude Code does not support (`mode`,
`steps`, `permissions`). This converter maps what can be mapped, and writes the
parts that cannot be enforced into a clearly-labelled section of the prompt body
so nothing is silently dropped.

Mapping rules (opencode action -> Claude Code tool):
    read      -> Read, Glob, Grep
    edit      -> Write, Edit
    shell     -> Bash
    subagent  -> Task
    skill     -> Skill
    browser/web -> WebFetch, WebSearch

A tool is dropped when its action is denied for resource "*". Fine-grained deny
patterns (e.g. `shell: rm -rf *`) have no Claude Code equivalent and are written
into a "Permission constraints" appendix instead.

Usage:
    convert-agents.py <agents_src_dir> <agents_dst_dir> [--check]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

TOOL_MAP = {
    "read": ["Read", "Glob", "Grep"],
    "edit": ["Write", "Edit"],
    "shell": ["Bash"],
    "subagent": ["Task"],
    "skill": ["Skill"],
    "browser": ["WebFetch", "WebSearch"],
}

ALWAYS_ON = ["TodoWrite"]


def split_frontmatter(text: str) -> tuple[dict, str]:
    if not text.startswith("---"):
        raise ValueError("file does not start with YAML frontmatter")
    _, fm, body = text.split("---", 2)
    data = yaml.safe_load(fm) or {}
    if not isinstance(data, dict):
        raise ValueError("frontmatter is not a mapping")
    return data, body.lstrip("\n")


def is_denied_for_all(perms: list, action: str) -> bool:
    for rule in perms:
        if not isinstance(rule, dict):
            continue
        if rule.get("action") == action and rule.get("resource") == "*" \
                and rule.get("effect") == "deny":
            return True
    return False


def allowed_tools(perms: list) -> list[str]:
    tools: list[str] = []
    for action, mapped in TOOL_MAP.items():
        if is_denied_for_all(perms, action):
            continue
        tools.extend(mapped)
    if is_denied_for_all(perms, "read"):
        return tools  # nothing readable; leave whatever remains
    return [*tools, *ALWAYS_ON]


def deny_lines(perms: list) -> list[str]:
    out = []
    for rule in perms:
        if not isinstance(rule, dict):
            continue
        if rule.get("effect") != "deny":
            continue
        action, resource = rule.get("action"), rule.get("resource")
        if action in {"read", "edit"} and resource in {
            "**/.env", "**/.env.*", "**/.ssh/**", "**/*.pem", "**/*id_rsa*"
        }:
            out.append(f"- no access to `{resource}` ({action})")
        elif action == "shell":
            out.append(f"- never run `{resource}`")
        elif action == "skill":
            out.append(f"- do not load skill `{resource}`")
    return out


def convert_one(src: Path) -> tuple[str, str]:
    data, body = split_frontmatter(src.read_text(encoding="utf-8"))
    name = src.stem
    desc = " ".join(str(data.get("description", "")).split())
    perms = data.get("permissions") or []

    tools = allowed_tools(perms)
    rules = deny_lines(perms)

    if rules:
        appendix = ["", "## Permission constraints", "",
                    "OpenCode enforces these as hard rules. Claude Code subagent",
                    "frontmatter cannot express pattern-level deny rules, so they are",
                    "listed here: honour them, and configure hooks if you need them",
                    "enforced mechanically.", ""]
        appendix += sorted(set(rules))
    else:
        appendix = []

    if data.get("mode") == "subagent":
        appendix += ["", "## Handoff", "",
                     "You are invoked as a subagent. Return a concise written",
                     "summary of what you did and what you found: the orchestrator",
                     "reads your summary, not your tool output."]

    front = {
        "name": name,
        "description": desc,
        "tools": ", ".join(tools),
    }
    head = yaml.safe_dump(front, sort_keys=False, width=1000, allow_unicode=True)
    out = f"---\n{head}---\n\n{body.rstrip()}\n"
    if appendix:
        out += "\n".join(appendix).rstrip() + "\n"
    return name, out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("src", type=Path)
    ap.add_argument("dst", type=Path)
    ap.add_argument("--check", action="store_true",
                    help="verify existing output matches; do not write")
    args = ap.parse_args()

    if not args.src.is_dir():
        print(f"FAIL  source directory not found: {args.src}", file=sys.stderr)
        return 2

    files = sorted(args.src.glob("*.md"))
    if not files:
        print(f"FAIL  no agent definitions in {args.src}", file=sys.stderr)
        return 2

    if not args.check:
        args.dst.mkdir(parents=True, exist_ok=True)

    failures = 0
    for src in files:
        try:
            name, text = convert_one(src)
        except Exception as exc:  # noqa: BLE001 - report, do not crash the sweep
            print(f"FAIL  {src.name}: {exc}", file=sys.stderr)
            failures += 1
            continue
        target = args.dst / f"{name}.md"
        if args.check:
            if not target.exists():
                print(f"FAIL  missing: {target}")
                failures += 1
            elif target.read_text(encoding="utf-8") != text:
                print(f"FAIL  stale: {target}")
                failures += 1
            else:
                print(f"PASS  {target.name}")
        else:
            target.write_text(text, encoding="utf-8")
            print(f"WROTE {target}")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
