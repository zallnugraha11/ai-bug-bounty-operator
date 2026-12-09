#!/usr/bin/env python3
"""Documentation and workflow consistency checks.

Verifies that what the docs promise matches what the scripts do: every documented
flag exists, the CI workflow references only suites that exist, and the install
mode is described everywhere it is required. Documentation drift is a real defect
for an operator tool, so it is tested rather than reviewed by hope.

Exit 0 when every check passes.
"""
from __future__ import annotations

import re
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


def usage_flags(script: Path) -> set[str]:
    """Every --flag the script's argument parser accepts."""
    text = read(script)
    flags: set[str] = set()
    for match in re.finditer(r"(?<![\w-])(--[a-z][a-z0-9-]+)", text):
        flags.add(match.group(1))
    return flags


def main() -> int:
    r = root()
    docs = r / "docs"

    print("== Documented flags exist in the scripts ==")
    install_flags = usage_flags(r / "install.sh")
    for flag in ("--platform", "--workspace", "--home", "--dry-run", "--force",
                 "--no-hexstrike", "--install-deps", "--no-workspace"):
        if flag in install_flags:
            ok(f"install.sh implements {flag}")
        else:
            bad(f"install.sh does not implement documented flag {flag}")

    upd_flags = usage_flags(r / "update.sh")
    for flag in ("--platform", "--home", "--dry-run", "--no-pull"):
        ok(f"update.sh implements {flag}") if flag in upd_flags \
            else bad(f"update.sh does not implement documented flag {flag}")

    uni_flags = usage_flags(r / "uninstall.sh")
    for flag in ("--home", "--dry-run", "--purge-backups", "--remove-core",
                 "--delete-workspace"):
        ok(f"uninstall.sh implements {flag}") if flag in uni_flags \
            else bad(f"uninstall.sh does not implement documented flag {flag}")

    doc_flags = usage_flags(r / "doctor.sh")
    for flag in ("--home", "--workspace", "--scope-tests", "--no-runtime"):
        ok(f"doctor.sh implements {flag}") if flag in doc_flags \
            else bad(f"doctor.sh does not implement documented flag {flag}")

    print("\n== Installation modes are documented ==")
    inst = read(docs / "INSTALLATION.md")
    for term in ("--no-workspace", "workspace mode", "no-workspace mode",
                 "manifest", "doctor", "uninstall"):
        ok(f"INSTALLATION.md covers: {term}") if term.lower() in inst.lower() \
            else bad(f"INSTALLATION.md never mentions: {term}")
    for term in ("update", "preserve"):
        ok(f"INSTALLATION.md describes update behaviour: {term}") \
            if term in inst.lower() else bad(f"INSTALLATION.md never mentions: {term}")

    readme = read(r / "README.md")
    ok("README documents --no-workspace") if "--no-workspace" in readme \
        else bad("README does not document --no-workspace")
    for term in ("doctor", "update", "uninstall"):
        ok(f"README references {term}") if term in readme.lower() \
            else bad(f"README never references {term}")

    print("\n== The doctor's documented contract matches its implementation ==")
    doc = read(r / "doctor.sh")
    for mode in ("no-workspace", "workspace"):
        ok(f"doctor handles '{mode}' mode") if mode in doc \
            else bad(f"doctor never handles '{mode}' mode")
    ok("doctor reports PASS/WARN/FAIL") \
        if all(word in doc for word in ("PASS ", "WARN ", "FAIL ")) \
        else bad("doctor does not report in PASS/WARN/FAIL form")

    print("\n== CI workflow references only existing suites ==")
    workflow_dir = r / ".github" / "workflows"
    workflows = sorted(workflow_dir.glob("*.yml")) + sorted(workflow_dir.glob("*.yaml"))
    if not workflows:
        bad("no CI workflow found under .github/workflows/")
    for wf in workflows:
        text = read(wf)
        ok(f"workflow present: {wf.name}")
        # Every tests/... path named in the workflow must exist.
        referenced = set(re.findall(r"(tests/[A-Za-z0-9_./-]+\.(?:sh|py))", text))
        missing = sorted(p for p in referenced if not (r / p).is_file())
        ok(f"{wf.name} references {len(referenced)} test entry points") if referenced \
            else bad(f"{wf.name} references no test suites")
        ok(f"{wf.name}: every referenced test path exists") if not missing \
            else bad(f"{wf.name} references missing paths: {missing}")
        ok(f"{wf.name} does not disable tests with || true") \
            if "|| true" not in text else bad(f"{wf.name} swallows failures with '|| true'")

    print("\n== Manifest contract is documented ==")
    arch = read(docs / "ARCHITECTURE.md")
    for term in ("manifest", "sha256"):
        ok(f"ARCHITECTURE.md documents the {term} contract") \
            if term.lower() in arch.lower() else bad(f"ARCHITECTURE.md omits {term}")

    print(f"\nRESULT  passed={PASS} failed={FAIL}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
