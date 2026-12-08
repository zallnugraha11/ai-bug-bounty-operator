#!/usr/bin/env python3
"""Materialise shared-core skills as Claude Code skill directories.

Claude Code expects `<skills-dir>/<name>/SKILL.md` with `name` and `description`
in the frontmatter. The shared core already uses that layout, so this script
validates and copies rather than rewriting: a skill whose frontmatter is not
usable by Claude Code fails loudly instead of being silently shipped broken.

Skills are only written when the destination does not exist, unless --force is
given, so operator edits are preserved across updates.

Usage:
    convert-skills.py <core_skills_dir> <dest_skills_dir> [--force] [--check]
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

import yaml


def read_frontmatter(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        raise ValueError("missing YAML frontmatter")
    _, fm, _ = text.split("---", 2)
    data = yaml.safe_load(fm) or {}
    if not isinstance(data, dict):
        raise ValueError("frontmatter is not a mapping")
    return data


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("src", type=Path)
    ap.add_argument("dst", type=Path)
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    if not args.src.is_dir():
        print(f"FAIL  source directory not found: {args.src}", file=sys.stderr)
        return 2

    skills = sorted(p for p in args.src.iterdir() if (p / "SKILL.md").is_file())
    if not skills:
        print(f"FAIL  no skills found in {args.src}", file=sys.stderr)
        return 2

    failures = 0
    for src in skills:
        name, desc = src.name, ""
        try:
            data = read_frontmatter(src / "SKILL.md")
            desc = " ".join(str(data.get("description", "")).split())
            declared = str(data.get("name", "")).strip()
            if not desc:
                raise ValueError("frontmatter has no description")
            if declared and declared != name:
                raise ValueError(f"frontmatter name '{declared}' != directory '{name}'")
        except Exception as exc:  # noqa: BLE001
            print(f"FAIL  {name}: {exc}", file=sys.stderr)
            failures += 1
            continue

        if len(desc) > 1024:
            print(f"WARN  {name}: description is {len(desc)} chars (limit is 1024)")
            desc = desc[:1021] + "..."

        target = args.dst / name
        if args.check:
            if (target / "SKILL.md").is_file():
                print(f"PASS  {name}")
            else:
                print(f"FAIL  missing: {target}")
                failures += 1
            continue

        if target.exists() and not args.force:
            print(f"KEEP  {target} (already present)")
            continue

        args.dst.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, target, dirs_exist_ok=args.force)
        print(f"WROTE {target}")

    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
