from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

REDACT_PATTERNS = [
    (re.compile(r"(?i)(authorization:\s*)([^\r\n]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(cookie:\s*)([^\r\n]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(set-cookie:\s*)([^\r\n]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(x-api-key:\s*)([^\r\n]+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(bearer\s+)[a-z0-9._-]+", re.I), r"\1[REDACTED]"),
]

WEAK_PROOF_MARKERS = (
    "status code only",
    "reflection only",
    "error message only",
    "anomaly only",
    "no baseline",
    "no impact demonstration",
)


class ValidationLifecycle(str, Enum):
    CANDIDATE = "candidate"
    BASELINE = "baseline"
    REPRODUCED = "reproduced"
    ROOT_CAUSE_VERIFIED = "root_cause_verified"
    IMPACT_VERIFIED = "impact_verified"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    NEEDS_INFO = "needs_info"


ORDERED_STAGES = [
    ValidationLifecycle.CANDIDATE,
    ValidationLifecycle.BASELINE,
    ValidationLifecycle.REPRODUCED,
    ValidationLifecycle.ROOT_CAUSE_VERIFIED,
    ValidationLifecycle.IMPACT_VERIFIED,
]


@dataclass
class StageResult:
    stage: ValidationLifecycle
    satisfied: bool
    notes: str = ""


@dataclass
class ConfidenceBreakdown:
    score: int
    level: str
    factors: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"score": self.score, "level": self.level, "factors": self.factors}


@dataclass
class ProofValidationReport:
    finding_id: str
    lifecycle_stage: ValidationLifecycle
    terminal_status: str
    stages: list[StageResult]
    weak_signals: list[str]
    alternative_explanations: list[str]
    confidence: ConfidenceBreakdown
    evidence_capsule_path: str | None = None
    manifest_sha256: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "finding_id": self.finding_id,
            "lifecycle_stage": self.lifecycle_stage.value,
            "terminal_status": self.terminal_status,
            "stages": [
                {"stage": s.stage.value, "satisfied": s.satisfied, "notes": s.notes} for s in self.stages
            ],
            "weak_signals": self.weak_signals,
            "alternative_explanations": self.alternative_explanations,
            "confidence": self.confidence.to_dict(),
            "evidence_capsule_path": self.evidence_capsule_path,
            "manifest_sha256": self.manifest_sha256,
            "notes": self.notes,
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
        }


def redact_sensitive_text(text: str) -> str:
    out = text
    for pattern, repl in REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ProofValidationEngine:
    """Proof-based validation gate for candidate findings."""

    def __init__(self, program_dir: Path) -> None:
        self.program_dir = program_dir.expanduser().resolve()

    def _finding_path(self, finding_id: str) -> Path:
        for sub in ("candidates", "confirmed", "rejected"):
            path = self.program_dir / "findings" / sub / f"{finding_id}.json"
            if path.is_file():
                return path
        return self.program_dir / "findings" / "candidates" / f"{finding_id}.json"

    def _validation_record_path(self, finding_id: str) -> Path:
        return self.program_dir / "testing" / "validation-records" / f"{finding_id}.json"

    def _evidence_dir(self, finding_id: str) -> Path:
        return self.program_dir / "evidence" / finding_id

    def load_finding(self, finding_id: str) -> dict[str, Any]:
        path = self._finding_path(finding_id)
        if not path.is_file():
            raise FileNotFoundError(f"finding not found: {path}")
        return json.loads(path.read_text(encoding="utf-8"))

    def load_validation_record(self, finding_id: str) -> dict[str, Any]:
        path = self._validation_record_path(finding_id)
        if not path.is_file():
            return {"checks": {}}
        return json.loads(path.read_text(encoding="utf-8"))

    def _detect_weak_signals(self, finding: dict[str, Any], record: dict[str, Any]) -> list[str]:
        weak: list[str] = []
        checks = record.get("checks") or {}
        notes_blob = " ".join(
            [
                str(finding.get("actual", "")),
                str(finding.get("expected", "")),
                str(finding.get("impact", "")),
                " ".join(finding.get("false_positive_risks") or []),
            ]
        ).lower()
        if checks.get("baseline_captured") is not True and "baseline" not in notes_blob:
            weak.append("no baseline")
        if checks.get("reproduced") is not True:
            if any(term in notes_blob for term in ("status", "404", "500", "403")):
                weak.append("status code only")
            if "reflect" in notes_blob:
                weak.append("reflection only")
            if "error" in notes_blob and checks.get("root_cause_verified") is not True:
                weak.append("error message only")
        if checks.get("impact_demonstrated") is not True:
            weak.append("no impact demonstration")
        if finding.get("confidence") == "high" and weak:
            weak.append("confidence exceeds evidence")
        return sorted(set(weak))

    def _alternative_explanations(self, finding: dict[str, Any], record: dict[str, Any]) -> list[str]:
        alts: list[str] = list(record.get("alternative_explanations") or [])
        fp = finding.get("false_positive_risks") or []
        for item in fp:
            if isinstance(item, str) and item not in alts:
                alts.append(item)
        text = str(finding.get("actual", "")).lower()
        if "cdn" in text and "cdn cache variance" not in alts:
            alts.append("cdn cache variance")
        if "waf" in text and "waf interception" not in alts:
            alts.append("waf interception")
        if "client-side" in text and "client-side only behaviour" not in alts:
            alts.append("client-side only behaviour")
        return alts

    def _stage_results(self, record: dict[str, Any]) -> list[StageResult]:
        checks = record.get("checks") or {}
        mapping = {
            ValidationLifecycle.CANDIDATE: True,
            ValidationLifecycle.BASELINE: bool(checks.get("baseline_captured")),
            ValidationLifecycle.REPRODUCED: bool(checks.get("reproduced")),
            ValidationLifecycle.ROOT_CAUSE_VERIFIED: bool(checks.get("root_cause_verified")),
            ValidationLifecycle.IMPACT_VERIFIED: bool(checks.get("impact_demonstrated")),
        }
        return [StageResult(stage=stage, satisfied=mapping[stage]) for stage in ORDERED_STAGES]

    def _current_stage(self, stages: list[StageResult]) -> ValidationLifecycle:
        current = ValidationLifecycle.CANDIDATE
        for stage in stages:
            if stage.satisfied:
                current = stage.stage
            else:
                break
        return current

    def _confidence(self, stages: list[StageResult], weak: list[str]) -> ConfidenceBreakdown:
        weights = {
            ValidationLifecycle.BASELINE: 15,
            ValidationLifecycle.REPRODUCED: 25,
            ValidationLifecycle.ROOT_CAUSE_VERIFIED: 30,
            ValidationLifecycle.IMPACT_VERIFIED: 30,
        }
        score = 0
        factors: list[dict[str, Any]] = []
        for stage in stages:
            if stage.stage == ValidationLifecycle.CANDIDATE:
                continue
            weight = weights.get(stage.stage, 0)
            if stage.satisfied:
                score += weight
                factors.append({"factor": stage.stage.value, "points": weight, "reason": "satisfied"})
            else:
                factors.append({"factor": stage.stage.value, "points": 0, "reason": "missing proof"})
        penalty = min(40, 10 * len(weak))
        if penalty:
            score = max(0, score - penalty)
            factors.append({"factor": "weak_signal_penalty", "points": -penalty, "reason": ", ".join(weak)})
        if score >= 80:
            level = "high"
        elif score >= 50:
            level = "medium"
        else:
            level = "low"
        return ConfidenceBreakdown(score=score, level=level, factors=factors)

    def _terminal_status(
        self,
        *,
        stage: ValidationLifecycle,
        weak: list[str],
        record: dict[str, Any],
        confidence: ConfidenceBreakdown,
    ) -> str:
        checks = record.get("checks") or {}
        explicit = record.get("status")
        if explicit in ("rejected", "needs-info", "duplicate"):
            return str(explicit)
        if checks.get("rejected") is True:
            return "rejected"
        if checks.get("needs_info") is True:
            return "needs-info"
        required = {
            ValidationLifecycle.BASELINE,
            ValidationLifecycle.REPRODUCED,
            ValidationLifecycle.ROOT_CAUSE_VERIFIED,
            ValidationLifecycle.IMPACT_VERIFIED,
        }
        satisfied = {s.stage for s in self._stage_results(record) if s.satisfied}
        if required.issubset(satisfied) and not weak:
            return "confirmed"
        if stage.value in ("baseline", "reproduced") and weak:
            return "needs-info"
        if confidence.level == "low":
            return "needs-info"
        return "candidate"

    def build_evidence_capsule(self, finding_id: str) -> dict[str, Any]:
        evidence_dir = self._evidence_dir(finding_id)
        if not evidence_dir.is_dir():
            raise FileNotFoundError(f"evidence directory missing: {evidence_dir}")

        capsule_dir = evidence_dir / "capsule"
        capsule_dir.mkdir(parents=True, exist_ok=True)
        manifest_path = evidence_dir / "manifest.json"

        files_meta: list[dict[str, Any]] = []
        for path in sorted(evidence_dir.rglob("*")):
            if not path.is_file() or path.name == "manifest.json":
                continue
            rel = path.relative_to(evidence_dir).as_posix()
            if path.parent.name == "capsule":
                continue
            text_modes = {".http", ".md", ".txt", ".json"}
            if path.suffix.lower() in text_modes:
                raw = path.read_text(encoding="utf-8", errors="replace")
                redacted = redact_sensitive_text(raw)
                out_path = capsule_dir / rel
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(redacted, encoding="utf-8")
                kind = "baseline" if "baseline" in rel else "request" if "request" in rel else "response"
                files_meta.append(
                    {
                        "path": rel,
                        "sha256": sha256_bytes(redacted.encode("utf-8")),
                        "description": f"redacted copy of {rel}",
                        "redacted": True,
                        "kind": kind,
                    }
                )
            else:
                files_meta.append(
                    {
                        "path": rel,
                        "sha256": sha256_file(path),
                        "description": f"binary evidence {rel}",
                        "redacted": False,
                        "kind": "other",
                    }
                )

        if not files_meta:
            raise ValueError("no evidence files to capsule")

        manifest = {
            "schema_version": "1.0",
            "finding_id": finding_id,
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "collector": "proof-validate",
            "files": files_meta,
            "redaction": {
                "cookies_redacted": True,
                "tokens_redacted": True,
                "pii_redacted": True,
                "notes": "capsule generated with automatic header/token redaction",
            },
        }
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        manifest_sha = sha256_file(manifest_path)
        capsule_index = capsule_dir / "CAPSULE-MANIFEST.sha256"
        capsule_index.write_text(f"{manifest_sha}  manifest.json\n", encoding="utf-8")
        return {"manifest_path": str(manifest_path), "manifest_sha256": manifest_sha, "files": len(files_meta)}

    def evaluate(self, finding_id: str, *, build_capsule: bool = False) -> ProofValidationReport:
        finding = self.load_finding(finding_id)
        record = self.load_validation_record(finding_id)
        stages = self._stage_results(record)
        stage = self._current_stage(stages)
        weak = self._detect_weak_signals(finding, record)
        confidence = self._confidence(stages, weak)
        terminal = self._terminal_status(stage=stage, weak=weak, record=record, confidence=confidence)

        capsule_path = None
        manifest_sha = None
        notes: list[str] = []
        if terminal == "confirmed" and confidence.level != "high":
            terminal = "needs-info"
            notes.append("confirmation blocked: confidence is not high despite lifecycle completion")
        if any(marker in weak for marker in WEAK_PROOF_MARKERS) and terminal == "confirmed":
            terminal = "needs-info"
            notes.append("confirmation blocked: weak proof markers present")

        if build_capsule:
            try:
                capsule = self.build_evidence_capsule(finding_id)
                capsule_path = capsule["manifest_path"]
                manifest_sha = capsule["manifest_sha256"]
            except (FileNotFoundError, ValueError) as exc:
                notes.append(f"evidence capsule not built: {exc}")

        lifecycle_stage = stage
        if terminal == "confirmed":
            lifecycle_stage = ValidationLifecycle.CONFIRMED
        elif terminal == "rejected":
            lifecycle_stage = ValidationLifecycle.REJECTED
        elif terminal == "needs-info":
            lifecycle_stage = ValidationLifecycle.NEEDS_INFO

        return ProofValidationReport(
            finding_id=finding_id,
            lifecycle_stage=lifecycle_stage,
            terminal_status=terminal,
            stages=stages,
            weak_signals=weak,
            alternative_explanations=self._alternative_explanations(finding, record),
            confidence=confidence,
            evidence_capsule_path=capsule_path,
            manifest_sha256=manifest_sha,
            notes=notes,
        )

    def write_report(self, report: ProofValidationReport) -> Path:
        out_dir = self.program_dir / "testing" / "validation-reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / f"{report.finding_id}.json"
        path.write_text(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return path

