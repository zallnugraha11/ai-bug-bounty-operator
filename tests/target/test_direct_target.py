#!/usr/bin/env python3
"""Direct-target (declared scope) tests. No network, no HackerOne.

Covers: authorization-confirmation gate (refuses without it), rule-type
inference without widening, manifest + workspace artifacts, schema
validity, real scope-gate behaviour (exact vs wildcard vs exclusion
vs URL path), and refusal to overwrite an existing manifest.

Exit 0 when every case passes.
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "core"))

from engine.direct_target import (  # noqa: E402
    build_direct_manifest,
    derive_slug,
    infer_asset_type,
)

PY = sys.executable or "python3"
PASS = 0
FAIL = 0


def ok(msg: str) -> None:
    global PASS
    PASS += 1
    print(f"PASS  {msg}")


def bad(msg: str, detail: str = "") -> None:
    global FAIL
    FAIL += 1
    print(f"FAIL  {msg}" + (f" -- {detail}" if detail else ""))


def check(cond: bool, msg: str, detail: str = "") -> None:
    ok(msg) if cond else bad(msg, detail)


def run_cli(*args: str, program_dir: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PY, "-I", str(REPO / "core" / "scripts" / "new-target.py"),
         "--program-dir", str(program_dir), *args],
        capture_output=True, text=True, timeout=60, check=False,
    )


def gate(program_dir: Path, target: str) -> int:
    result = subprocess.run(
        [PY, "-I", str(REPO / "core" / "scripts" / "scope-check.py"),
         str(program_dir), target, "--json"],
        capture_output=True, text=True, timeout=30, check=False,
    )
    return result.returncode


def test_type_inference() -> None:
    cases = {
        "example.com": "domain",
        "*.example.com": "wildcard",
        "https://api.example.com": "url",
        "https://app.example.com/api/*": "url",
        "example.com/api/*": "url",
        "203.0.113.10": "ip",
        "10.0.0.0/8": "cidr",
        "2001:db8::/32": "cidr",
    }
    for value, expected in cases.items():
        got = infer_asset_type(value)
        check(got == expected, f"infer: {value!r} -> {expected}", f"got {got}")
    check(derive_slug("https://App.Example.com:8443/x") == "app-example-com",
          "slug derivation: URL reduced to host slug")


def test_confirmation_gate_and_overwrite() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        program_dir = Path(tmp) / "demo"
        refused = run_cli("--slug", "demo", "--target", "example.com",
                          program_dir=program_dir)
        check(refused.returncode == 2 and "REFUSE" in refused.stderr,
              "gate: refuses without --i-confirm-authorized", refused.stderr[:200])
        check(not (program_dir / "scope" / "program-intelligence.json").exists(),
              "gate: nothing created when unconfirmed")

        created = run_cli("--slug", "demo", "--target", "example.com",
                          "--i-confirm-authorized", program_dir=program_dir)
        check(created.returncode == 0, "gate: confirmed creation succeeds", created.stderr[:200])
        manifest_before = (program_dir / "scope" / "program-intelligence.json").read_text(encoding="utf-8")

        again = run_cli("--slug", "demo", "--target", "other.example.com",
                        "--i-confirm-authorized", program_dir=program_dir)
        check(again.returncode == 3, "gate: second run refuses to overwrite (exit 3)")
        check((program_dir / "scope" / "program-intelligence.json").read_text(encoding="utf-8") == manifest_before,
              "gate: existing manifest untouched after refused overwrite")


def test_manifest_and_scope_gate() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        program_dir = Path(tmp) / "demo"
        created = run_cli(
            "--slug", "demo",
            "--target", "example.com",
            "--target", "*.example.com",
            "--target", "https://api.example.com/v1/*",
            "--exclude", "admin.example.com",
            "--note", "Staging is owned by the same team",
            "--i-confirm-authorized",
            program_dir=program_dir,
        )
        check(created.returncode == 0, "workspace: created with confirmation", created.stderr[:300])
        if created.returncode != 0:
            return
        manifest = json.loads((program_dir / "scope" / "program-intelligence.json").read_text(encoding="utf-8"))
        check(manifest["program"]["state"] == "declared_scope",
              "manifest: declared_scope state (not a HackerOne program)")
        check(manifest.get("declared_scope", {}).get("hackerone_program") is False,
              "manifest: explicitly not a HackerOne program")
        check(manifest["confidence"] == "medium", "manifest: declared scope starts at medium confidence")
        check(manifest["testing_rules"]["brute_force"] == "prohibited"
              and manifest["testing_rules"]["dos"] == "prohibited",
              "manifest: conservative testing defaults")
        check(manifest["rate_limits"]["requests_per_second"] == 2,
              "manifest: conservative default rate limit")
        types = {a["value"]: a["type"] for a in manifest["scope"]["in_scope"]}
        check(types.get("example.com") == "domain" and types.get("*.example.com") == "wildcard",
              "manifest: apex stays domain, wildcard stays wildcard", str(types))
        policy = (program_dir / "scope" / "policy.md").read_text(encoding="utf-8")
        check("NOT a HackerOne program" in policy and "Staging is owned" in policy,
              "policy.md: declares direct-target basis + researcher notes")
        check((program_dir / "workspace.json").is_file(), "workspace: workspace.json scaffolded")
        check(json.loads((program_dir / "workspace.json").read_text(encoding="utf-8"))["active_testing_allowed"] is False,
              "workspace: active testing starts disabled until review")

        # A workspace built only from the apex must NOT authorize subdomains.
        apex_only = Path(tmp) / "apex"
        run_cli("--slug", "apex", "--target", "example.com",
                "--i-confirm-authorized", program_dir=apex_only)
        check(gate(apex_only, "https://example.com/") == 0, "gate: apex allowed by apex rule")
        check(gate(apex_only, "https://www.example.com/") == 1,
              "gate: subdomain NOT widened from apex rule (fail closed)")

        check(gate(program_dir, "https://example.com/") == 0, "gate: declared apex in scope")
        check(gate(program_dir, "https://www.example.com/") == 0, "gate: wildcard subdomain in scope")
        check(gate(program_dir, "https://admin.example.com/") == 1, "gate: declared exclusion wins")
        check(gate(program_dir, "https://unrelated.example.net/") == 1, "gate: unrelated host denied")
        check(gate(program_dir, "https://api.example.com/v1/users") == 0, "gate: URL path rule matches inside path")
        check(gate(program_dir, "https://other.example.com/v1/users") == 0,
              "gate: wildcard covers sibling host paths")

    # Schema validity when jsonschema is available (CI-safe optional).
    try:
        import jsonschema
    except ImportError:
        print("SKIP  jsonschema not installed; manifest schema check skipped")
        return
    manifest, _ = build_direct_manifest(
        slug="demo", targets=["example.com", "*.example.com"], excludes=["admin.example.com"],
    )
    schema = json.loads((REPO / "core/bug-bounty/schemas/program-intelligence.schema.json").read_text(encoding="utf-8"))
    try:
        jsonschema.validate(manifest, schema)
        ok("schema: direct-target manifest validates against program-intelligence.schema.json")
    except Exception as exc:  # noqa: BLE001
        bad("schema: direct-target manifest validation", str(exc)[:300])


def main() -> int:
    test_type_inference()
    test_confirmation_gate_and_overwrite()
    test_manifest_and_scope_gate()
    print(f"\nRESULT  passed={PASS} failed={FAIL}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
