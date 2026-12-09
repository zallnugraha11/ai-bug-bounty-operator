#!/usr/bin/env python3
"""Scope-enforcement test suite.

Each case builds a temporary program workspace, runs the real scope gate, and
asserts the exit code. No network access, no target traffic.

Exit 0 when every case passes.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

IN_SCOPE, OUT_OF_SCOPE = 0, 1

PY = sys.executable or "python3"


def gate_script() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / "core" / "scripts" / "scope-check.py"
        if candidate.is_file():
            return candidate
    raise SystemExit("FAIL  could not locate core/scripts/scope-check.py")


def run_gate(program_dir: Path, target: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PY, "-I", str(gate_script()), str(program_dir), target, "--json"],
        capture_output=True, text=True, timeout=30, check=False,
    )


def make_program(root: Path, in_scope: list[str], out_of_scope: list[str] | None = None,
                 use_json: bool = False) -> Path:
    scope = root / "scope"
    scope.mkdir(parents=True, exist_ok=True)
    if use_json:
        (scope / "program-intelligence.json").write_text(json.dumps({
            "program": {"handle": "test"},
            "scope": {
                "in_scope": [{"value": v, "type": "domain"} for v in in_scope],
                "out_of_scope": [{"value": v, "type": "domain"} for v in (out_of_scope or [])],
            },
        }), encoding="utf-8")
    else:
        (scope / "in-scope.txt").write_text("\n".join(in_scope) + "\n", encoding="utf-8")
        if out_of_scope:
            (scope / "out-of-scope.txt").write_text("\n".join(out_of_scope) + "\n", encoding="utf-8")
    return root


CASES: list[tuple[str, list[str], list[str], str, int, bool]] = [
    # name, in_scope, out_of_scope, target, expected exit, use_json
    ("exact host allowed",              ["example.com"], [], "https://example.com/", IN_SCOPE, False),
    ("exact host only, subdomain fails", ["example.com"], [], "https://www.example.com/", OUT_OF_SCOPE, False),
    ("wildcard covers subdomain",       ["*.example.com"], [], "https://api.example.com/", IN_SCOPE, False),
    ("wildcard does not cover apex",    ["*.example.com"], [], "https://example.com/", OUT_OF_SCOPE, False),
    ("apex plus wildcard recorded",     ["example.com", "*.example.com"], [], "https://example.com/", IN_SCOPE, False),
    ("out-of-scope overrides in-scope", ["example.com", "*.example.com"], ["admin.example.com"], "https://admin.example.com/", OUT_OF_SCOPE, False),
    ("sibling subdomain still allowed", ["*.example.com"], ["admin.example.com"], "https://api.example.com/", IN_SCOPE, False),
    ("lookalike domain rejected",       ["example.com"], [], "https://example.com.evil.net/", OUT_OF_SCOPE, False),
    ("suffix confusion rejected",       ["*.example.com"], [], "https://notexample.com/", OUT_OF_SCOPE, False),
    ("path rule matches",               ["example.com/api/*"], [], "https://example.com/api/v1/users", IN_SCOPE, False),
    ("path rule outside path fails",    ["example.com/api/*"], [], "https://example.com/admin", OUT_OF_SCOPE, False),
    ("cidr inside",                     ["10.0.0.0/8"], [], "http://10.20.30.40/", IN_SCOPE, False),
    ("cidr outside",                    ["10.0.0.0/8"], [], "http://192.168.1.1/", OUT_OF_SCOPE, False),
    ("json manifest authority",         ["*.test.example"], [], "https://a.test.example/", IN_SCOPE, True),
    ("json manifest exclusion",         ["*.test.example"], ["a.test.example"], "https://a.test.example/", OUT_OF_SCOPE, True),
    ("case-insensitive host",           ["Example.COM"], [], "https://EXAMPLE.com/", IN_SCOPE, False),
    ("trailing dot normalised",         ["example.com"], [], "https://example.com./", IN_SCOPE, False),
    ("unrelated host rejected",         ["example.com"], [], "https://unrelated.org/", OUT_OF_SCOPE, False),
    # HackerOne structured-scope URL assets publish no path
    # (https://api.example.com); such a rule means the whole host, and
    # an out-of-scope URL asset must override a broader wildcard.
    ("url asset no-path matches root",  ["https://api.example.com"], [], "https://api.example.com/", IN_SCOPE, False),
    ("url out-rule overrides wildcard", ["*.example.com"], ["https://internal.example.com"], "https://internal.example.com/", OUT_OF_SCOPE, False),
]


def main() -> int:
    failures = 0
    passed = 0

    for name, in_scope, out_of_scope, target, expected, use_json in CASES:
        with tempfile.TemporaryDirectory() as tmp:
            program = make_program(Path(tmp), in_scope, out_of_scope, use_json)
            result = run_gate(program, target)
            if result.returncode == expected:
                print(f"PASS  {name}")
                passed += 1
            else:
                print(f"FAIL  {name}: exit {result.returncode} (expected {expected})")
                print(f"      target={target} in={in_scope} out={out_of_scope}")
                if result.stdout.strip():
                    print(f"      stdout: {result.stdout.strip()[:400]}")
                if result.stderr.strip():
                    print(f"      stderr: {result.stderr.strip()[:400]}")
                failures += 1

    # Fail-closed behaviours that are not about a single target.
    with tempfile.TemporaryDirectory() as tmp:
        empty = Path(tmp)
        (empty / "scope").mkdir(parents=True, exist_ok=True)
        result = run_gate(empty, "https://example.com/")
        if result.returncode == 0:
            print("FAIL  no rules must not authorise a target")
            failures += 1
        else:
            print(f"PASS  no rules fails closed (exit {result.returncode})")
            passed += 1

    with tempfile.TemporaryDirectory() as tmp:
        broken = Path(tmp) / "scope"
        broken.mkdir(parents=True, exist_ok=True)
        (broken / "program-intelligence.json").write_text("{not json", encoding="utf-8")
        result = run_gate(Path(tmp), "https://example.com/")
        if result.returncode == 0:
            print("FAIL  malformed manifest must not authorise a target")
            failures += 1
        else:
            print(f"PASS  malformed manifest fails closed (exit {result.returncode})")
            passed += 1

    print(f"\nRESULT  passed={passed} failed={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
