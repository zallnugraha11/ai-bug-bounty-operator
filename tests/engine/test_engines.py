#!/usr/bin/env python3
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "core" / "scripts"
ENGINE = REPO / "core" / "engine"


def _program_fixture() -> tuple[tempfile.TemporaryDirectory, Path]:
    tmp = tempfile.TemporaryDirectory()
    program = Path(tmp.name) / "demo-program"
    program.mkdir()
    (program / "scope").mkdir()
    (program / "testing").mkdir()
    (program / "findings" / "candidates").mkdir(parents=True)
    manifest = {
        "schema_version": "1.0",
        "program": {"handle": "demo", "name": "Demo", "url": "https://hackerone.com/demo"},
        "policy": {
            "source_url": "https://example.com/policy",
            "retrieved_at": "2026-12-09T00:00:00Z",
            "sha256": "a" * 64,
            "text_path": "scope/policy.md",
        },
        "scope": {
            "in_scope": [{"value": "app.example.com", "type": "domain"}],
            "out_of_scope": [],
        },
        "testing_rules": {
            "automated_testing": "allowed",
            "brute_force": "prohibited",
            "dos": "prohibited",
            "social_engineering": "prohibited",
            "physical": "prohibited",
            "file_upload": "restricted",
            "data_access": "restricted",
        },
        "rate_limits": {"requests_per_second": 10, "max_concurrency": 10, "source": "default"},
        "extracted_at": "2026-12-09T00:00:00Z",
        "confidence": "high",
        "unknowns": [],
    }
    (program / "scope" / "program-intelligence.json").write_text(json.dumps(manifest), encoding="utf-8")
    (program / "scope" / "in-scope.txt").write_text("app.example.com\n", encoding="utf-8")
    return tmp, program


def run_script(script: str, *args: str) -> subprocess.CompletedProcess[str]:
    env = {"PYTHONPATH": str(REPO / "core")}
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPTS / script), *args],
        capture_output=True,
        text=True,
        check=False,
        env=env,
        cwd=str(SCRIPTS),
    )


def test_rate_budget_acquire_and_record() -> None:
    tmp, program = _program_fixture()
    try:
        acquire = run_script(
            "rate-budget.py",
            str(program),
            "acquire",
            "https://app.example.com/health",
            "--agent",
            "recon",
            "--tool",
            "curl",
        )
        assert acquire.returncode == 0, acquire.stderr
        payload = json.loads(acquire.stdout)
        assert payload["allowed"] is True

        released = run_script(
            "rate-budget.py",
            str(program),
            "record",
            "https://app.example.com/health",
            "--agent",
            "recon",
            "--tool",
            "curl",
            "--status",
            "200",
        )
        assert released.returncode == 0, released.stderr

        duplicate = run_script(
            "rate-budget.py",
            str(program),
            "acquire",
            "https://app.example.com/health",
            "--agent",
            "recon",
            "--tool",
            "curl",
        )
        assert duplicate.returncode == 3
        dup_payload = json.loads(duplicate.stdout)
        assert dup_payload["duplicate"] is True

        record = run_script(
            "rate-budget.py",
            str(program),
            "record",
            "https://app.example.com/health",
            "--agent",
            "recon",
            "--tool",
            "curl",
            "--status",
            "429",
        )
        assert record.returncode == 0, record.stderr
        log_path = program / "testing" / "rate-budget-log.jsonl"
        assert log_path.is_file()
        assert "429" in log_path.read_text(encoding="utf-8")
    finally:
        tmp.cleanup()


def test_proof_validate_blocks_weak_confirmation() -> None:
    tmp, program = _program_fixture()
    try:
        finding = {
            "schema_version": "1.0",
            "id": "F-demo-001",
            "status": "candidate",
            "title": "Possible reflected input",
            "asset": "app.example.com",
            "endpoint": "/search",
            "method": "GET",
            "vuln_class": "xss",
            "hypothesis": "reflected parameter",
            "reproduction": ["send payload"],
            "expected": "encoded output",
            "actual": "reflection only in response",
            "impact": "unknown",
            "confidence": "high",
            "severity_estimate": "low",
            "evidence": [],
            "false_positive_risks": ["waf interception"],
            "created_at": "2026-12-09T00:00:00Z",
        }
        (program / "findings" / "candidates" / "F-demo-001.json").write_text(
            json.dumps(finding), encoding="utf-8"
        )
        record = {
            "schema_version": "1.0",
            "finding_id": "F-demo-001",
            "checks": {"baseline_captured": False, "reproduced": False},
        }
        rec_dir = program / "testing" / "validation-records"
        rec_dir.mkdir(parents=True, exist_ok=True)
        (rec_dir / "F-demo-001.json").write_text(json.dumps(record), encoding="utf-8")

        proc = run_script("proof-validate.py", str(program), "F-demo-001")
        assert proc.returncode == 0, proc.stderr
        report = json.loads(proc.stdout)
        assert report["terminal_status"] != "confirmed"
        assert "reflection only" in " ".join(report["weak_signals"])
    finally:
        tmp.cleanup()


def test_hypothesis_engine_workflow() -> None:
    tmp, program = _program_fixture()
    try:
        observe = run_script(
            "hypothesis-engine.py",
            str(program),
            "observe",
            "--note",
            "GraphQL endpoint found",
            "--source",
            "recon",
        )
        assert observe.returncode == 0, observe.stderr
        hyp = run_script(
            "hypothesis-engine.py",
            str(program),
            "hypothesize",
            "--title",
            "BOLA on /api/user",
            "--vuln-class",
            "bola",
            "--target",
            "https://app.example.com/api/user/1",
            "--rationale",
            "numeric id in URL",
            "--techniques",
            "two-account",
        )
        assert hyp.returncode == 0, hyp.stderr
        ranked = run_script("hypothesis-engine.py", str(program), "prioritize")
        assert ranked.returncode == 0, ranked.stderr
        board = json.loads((program / "testing" / "hypothesis-board.json").read_text(encoding="utf-8"))
        assert board["hypotheses"]
        assert board["hypotheses"][0]["priority_score"] > 0
    finally:
        tmp.cleanup()



def test_hypothesis_prioritize_breakdown_and_next() -> None:
    tmp, program = _program_fixture()
    try:
        run_script(
            "hypothesis-engine.py",
            str(program),
            "observe",
            "--note",
            "API /api/user uses numeric ids",
            "--source",
            "recon",
            "--asset",
            "https://app.example.com/api/user/1",
        )
        hyp = run_script(
            "hypothesis-engine.py",
            str(program),
            "hypothesize",
            "--title",
            "BOLA on user API",
            "--vuln-class",
            "bola",
            "--target",
            "https://app.example.com/api/user/1",
            "--rationale",
            "numeric id observed on authenticated route",
        )
        assert hyp.returncode == 0, hyp.stderr
        ranked = run_script("hypothesis-engine.py", str(program), "prioritize")
        assert ranked.returncode == 0, ranked.stderr
        board = json.loads((program / "testing" / "hypothesis-board.json").read_text(encoding="utf-8"))
        first = board["hypotheses"][0]
        assert first.get("priority_breakdown")
        assert first.get("recommended_techniques")
        assert (program / "testing" / "hypotheses.md").is_file()
        nxt = run_script("hypothesis-engine.py", str(program), "next", "--limit", "1")
        assert nxt.returncode == 0, nxt.stderr
        payload = json.loads(nxt.stdout)
        assert payload and payload[0]["status"] == "open"
    finally:
        tmp.cleanup()


def test_engine_modules_importable() -> None:
    sys.path.insert(0, str(REPO / "core"))
    from engine import (  # noqa: WPS433
        AdaptiveHypothesisEngine,
        ProofValidationEngine,
        RateBudgetController,
        ValidationLifecycle,
    )

    assert ValidationLifecycle.CONFIRMED.value == "confirmed"
    assert RateBudgetController is not None
    assert ProofValidationEngine is not None
    assert AdaptiveHypothesisEngine is not None


if __name__ == "__main__":
    test_engine_modules_importable()
    test_rate_budget_acquire_and_record()
    test_proof_validate_blocks_weak_confirmation()
    test_hypothesis_engine_workflow()
    test_hypothesis_prioritize_breakdown_and_next()
    print("PASS  engine tests")

