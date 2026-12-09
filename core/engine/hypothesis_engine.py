from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any


class HypothesisPhase(str, Enum):
    OBSERVE = "observe"
    MODEL = "model"
    HYPOTHESIZE = "hypothesize"
    PRIORITIZE = "prioritize"
    TEST = "test"
    ANALYZE = "analyze"
    UPDATE = "update"


TERMINAL_STATUSES = {"confirmed", "rejected", "stopped", "not_applicable"}

# Base weights by vulnerability class (aligned with finding.schema.json).
VULN_CLASS_WEIGHTS: dict[str, int] = {
    "auth": 28,
    "authz": 30,
    "idor": 32,
    "bola": 32,
    "bfla": 30,
    "business-logic": 26,
    "sqli": 24,
    "nosqli": 22,
    "xss": 18,
    "ssrf": 22,
    "jwt": 24,
    "graphql": 20,
    "mass-assignment": 22,
    "shadow-api": 20,
    "misconfig": 14,
    "data-exposure": 16,
    "file-upload": 20,
    "session": 22,
    "rate-limit": 10,
    "info-disclosure": 8,
    "other": 8,
}

TECHNIQUE_MATRIX: dict[str, list[str]] = {
    "auth": ["credential-flow-review", "oauth-redirect-check", "password-reset-diff"],
    "authz": ["two-account-object-swap", "role-matrix", "forced-browsing"],
    "idor": ["two-account-object-swap", "id-increment", "uuid-guess-control"],
    "bola": ["two-account-object-swap", "collection-endpoint-diff"],
    "bfla": ["role-matrix", "admin-route-with-user-token"],
    "business-logic": ["state-machine-abuse", "coupon-race-safe", "limit-bypass-single"],
    "sqli": ["boolean-diff", "error-marker", "bind-parameter-probe"],
    "xss": ["context-specific-marker", "dom-sink-trace"],
    "ssrf": ["oast-single-callback", "internal-ip-block-diff"],
    "jwt": ["alg-none-reject-check", "claim-tamper", "key-confusion-safe"],
    "graphql": ["introspection-policy", "batching-abuse-safe", "bola-on-node-id"],
    "mass-assignment": ["hidden-field-injection", "role-field-probe"],
    "shadow-api": ["version-prefix-diff", "mobile-backup-route"],
    "misconfig": ["debug-flag-check", "directory-listing-safe"],
    "file-upload": ["content-type-confusion-safe", "extension-bypass-marker"],
}

STACK_TECHNIQUES: dict[str, list[str]] = {
    "graphql": ["introspection-policy", "bola-on-node-id"],
    "jwt": ["claim-tamper", "alg-none-reject-check"],
    "react": ["dom-sink-trace"],
    "spring": ["mass-assignment-probe", "actuator-safe"],
    "laravel": ["debug-mode-check", "route-enumeration-safe"],
    "aws": ["metadata-ssrf-safe", "s3-acl-marker"],
}

NEGATIVE_OUTCOMES = {"not_vulnerable", "not_reproducible", "out_of_scope", "blocked_by_policy"}


@dataclass
class Hypothesis:
    id: str
    title: str
    vuln_class: str
    target: str
    rationale: str
    phase: HypothesisPhase
    priority_score: int
    status: str
    techniques: list[str]
    evidence: list[str]
    created_at: str
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "vuln_class": self.vuln_class,
            "target": self.target,
            "rationale": self.rationale,
            "phase": self.phase.value,
            "priority_score": self.priority_score,
            "status": self.status,
            "techniques": self.techniques,
            "evidence": self.evidence,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class AdaptiveHypothesisEngine:
    """Adaptive testing intelligence with explicit OBSERVE→UPDATE workflow."""

    def __init__(self, program_dir: Path) -> None:
        self.program_dir = program_dir.expanduser().resolve()
        self.board_path = self.program_dir / "testing" / "hypothesis-board.json"
        self.context_path = self.program_dir / "attack-surface" / "application-model.json"
        self.intel_path = self.program_dir / "scope" / "program-intelligence.json"
        self.tech_path = self.program_dir / "recon" / "technologies.json"
        self.surface_path = self.program_dir / "attack-surface" / "attack-surface.md"

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def _load_board(self) -> dict[str, Any]:
        if not self.board_path.is_file():
            return {
                "schema_version": "1.0",
                "observations": [],
                "model": {},
                "hypotheses": [],
                "history": [],
            }
        return json.loads(self.board_path.read_text(encoding="utf-8"))

    def _save_board(self, board: dict[str, Any]) -> None:
        self.board_path.parent.mkdir(parents=True, exist_ok=True)
        self.board_path.write_text(json.dumps(board, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def _append_history(self, board: dict[str, Any], phase: HypothesisPhase, detail: dict[str, Any]) -> None:
        board.setdefault("history", []).append({"phase": phase.value, "at": self._now(), "detail": detail})

    def _load_program_intel(self) -> dict[str, Any]:
        if not self.intel_path.is_file():
            return {}
        try:
            return json.loads(self.intel_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}

    def _load_stack_signals(self, board: dict[str, Any]) -> list[str]:
        signals: list[str] = []
        model = board.get("model") or {}
        signals.extend(t.lower() for t in model.get("technologies") or [])
        if self.tech_path.is_file():
            try:
                data = json.loads(self.tech_path.read_text(encoding="utf-8"))
                if isinstance(data, list):
                    for item in data:
                        if isinstance(item, dict) and item.get("technology"):
                            signals.append(str(item["technology"]).lower())
                elif isinstance(data, dict):
                    for value in data.values():
                        if isinstance(value, str):
                            signals.append(value.lower())
            except json.JSONDecodeError:
                pass
        if self.surface_path.is_file():
            text = self.surface_path.read_text(encoding="utf-8", errors="replace").lower()
            for token in ("graphql", "jwt", "oauth", "saml", "stripe", "admin", "api gateway"):
                if token in text:
                    signals.append(token.replace(" ", "-"))
        return sorted(set(signals))

    def _observation_support(self, hypothesis: dict[str, Any], board: dict[str, Any]) -> int:
        asset = hypothesis.get("target", "").lower()
        hits = 0
        for obs in board.get("observations") or []:
            blob = " ".join([str(obs.get("note", "")), str(obs.get("asset", ""))]).lower()
            if asset and asset in blob:
                hits += 2
            elif any(word in blob for word in hypothesis.get("title", "").lower().split()[:3]):
                hits += 1
        return min(15, hits * 3)

    def _policy_adjustment(self, hypothesis: dict[str, Any], intel: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
        factors: list[dict[str, Any]] = []
        delta = 0
        rules = intel.get("testing_rules") or {}
        vuln = hypothesis.get("vuln_class", "")
        if rules.get("automated_testing") == "prohibited":
            delta -= 25
            factors.append({"factor": "policy_automated_testing", "points": -25, "reason": "prohibited"})
        if rules.get("brute_force") == "prohibited" and vuln in ("auth", "jwt"):
            delta -= 10
            factors.append({"factor": "policy_brute_force", "points": -10, "reason": "auth brute force prohibited"})
        if rules.get("file_upload") == "prohibited" and vuln == "file-upload":
            delta -= 30
            factors.append({"factor": "policy_file_upload", "points": -30, "reason": "upload testing prohibited"})
        if intel.get("confidence") == "low":
            delta -= 5
            factors.append({"factor": "intel_confidence", "points": -5, "reason": "low program-intelligence confidence"})
        return delta, factors

    def _score_hypothesis(self, hypothesis: dict[str, Any], board: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
        factors: list[dict[str, Any]] = []
        vuln = str(hypothesis.get("vuln_class") or "other")
        base = VULN_CLASS_WEIGHTS.get(vuln, VULN_CLASS_WEIGHTS["other"])
        factors.append({"factor": "vuln_class", "points": base, "reason": vuln})
        score = base

        stack = self._load_stack_signals(board)
        text = " ".join(
            [hypothesis.get("title", ""), hypothesis.get("rationale", ""), hypothesis.get("target", "")]
        ).lower()
        stack_hits = [t for t in stack if t in text or t.replace("-", "") in text.replace("-", "")]
        if stack_hits:
            score += 12
            factors.append({"factor": "stack_alignment", "points": 12, "reason": ", ".join(stack_hits[:5])})

        obs_pts = self._observation_support(hypothesis, board)
        if obs_pts:
            score += obs_pts
            factors.append({"factor": "observation_support", "points": obs_pts, "reason": "observations back hypothesis"})

        evidence_n = len(hypothesis.get("evidence") or [])
        if evidence_n:
            ev_pts = min(12, evidence_n * 4)
            score += ev_pts
            factors.append({"factor": "test_evidence", "points": ev_pts, "reason": f"{evidence_n} evidence item(s)"})

        if hypothesis.get("analysis", {}).get("supports_hypothesis") is True:
            score += 10
            factors.append({"factor": "analysis_supports", "points": 10, "reason": "last analysis supports"})
        elif hypothesis.get("analysis", {}).get("supports_hypothesis") is False:
            score -= 8
            factors.append({"factor": "analysis_refutes", "points": -8, "reason": "last analysis weakens hypothesis"})

        negative_n = sum(
            1
            for entry in hypothesis.get("evidence") or []
            if any(marker in str(entry).lower() for marker in NEGATIVE_OUTCOMES)
        )
        if negative_n >= 2:
            score -= 15
            factors.append({"factor": "negative_evidence", "points": -15, "reason": "multiple negative test outcomes"})

        intel = self._load_program_intel()
        policy_delta, policy_factors = self._policy_adjustment(hypothesis, intel)
        score += policy_delta
        factors.extend(policy_factors)

        if hypothesis.get("status") in TERMINAL_STATUSES:
            score -= 100
            factors.append({"factor": "terminal_status", "points": -100, "reason": str(hypothesis.get("status"))})

        return max(0, score), factors

    def select_techniques(self, hypothesis: dict[str, Any], board: dict[str, Any] | None = None) -> list[str]:
        board = board or self._load_board()
        vuln = str(hypothesis.get("vuln_class") or "other")
        selected: list[str] = list(TECHNIQUE_MATRIX.get(vuln, TECHNIQUE_MATRIX.get("misconfig", [])))
        for tech in self._load_stack_signals(board):
            for key, techniques in STACK_TECHNIQUES.items():
                if key in tech:
                    for item in techniques:
                        if item not in selected:
                            selected.append(item)
        for existing in hypothesis.get("techniques") or []:
            if existing not in selected:
                selected.append(existing)
        return selected[:8]

    def observe(self, *, note: str, source: str, asset: str = "") -> dict[str, Any]:
        board = self._load_board()
        entry = {"note": note, "source": source, "asset": asset, "at": self._now()}
        board.setdefault("observations", []).append(entry)
        self._append_history(board, HypothesisPhase.OBSERVE, entry)
        self._save_board(board)
        return entry

    def model(self, *, technologies: list[str], architecture: str, notes: str = "") -> dict[str, Any]:
        board = self._load_board()
        model = {"technologies": technologies, "architecture": architecture, "notes": notes, "updated_at": self._now()}
        if self.context_path.is_file():
            try:
                model["application_model"] = json.loads(self.context_path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                model["application_model_error"] = "invalid application-model.json"
        board["model"] = model
        self._append_history(board, HypothesisPhase.MODEL, {"technologies": technologies, "architecture": architecture})
        self._save_board(board)
        return model

    def hypothesize(
        self,
        *,
        title: str,
        vuln_class: str,
        target: str,
        rationale: str,
        techniques: list[str] | None = None,
    ) -> Hypothesis:
        board = self._load_board()
        hypothesis = Hypothesis(
            id=f"H-{uuid.uuid4().hex[:10]}",
            title=title,
            vuln_class=vuln_class,
            target=target,
            rationale=rationale,
            phase=HypothesisPhase.HYPOTHESIZE,
            priority_score=0,
            status="open",
            techniques=techniques or [],
            evidence=[],
            created_at=self._now(),
            updated_at=self._now(),
        )
        board.setdefault("hypotheses", []).append(hypothesis.to_dict())
        self._append_history(board, HypothesisPhase.HYPOTHESIZE, {"id": hypothesis.id, "title": title})
        self._save_board(board)
        return hypothesis

    def prioritize(self) -> list[dict[str, Any]]:
        board = self._load_board()
        ranked: list[dict[str, Any]] = []
        for item in board.get("hypotheses") or []:
            item = dict(item)
            score, breakdown = self._score_hypothesis(item, board)
            item["priority_score"] = score
            item["priority_breakdown"] = breakdown
            item["recommended_techniques"] = self.select_techniques(item, board)
            item["phase"] = HypothesisPhase.PRIORITIZE.value
            item["updated_at"] = self._now()
            ranked.append(item)
        ranked.sort(key=lambda h: h["priority_score"], reverse=True)
        board["hypotheses"] = ranked
        self._append_history(board, HypothesisPhase.PRIORITIZE, {"count": len(ranked)})
        self._save_board(board)
        self.export_markdown_summary()
        return ranked

    def next_action(self, *, limit: int = 1) -> list[dict[str, Any]]:
        board = self._load_board()
        open_items = [h for h in board.get("hypotheses") or [] if h.get("status") == "open"]
        if not open_items:
            return []
        scored: list[dict[str, Any]] = []
        for item in open_items:
            entry = dict(item)
            score, breakdown = self._score_hypothesis(entry, board)
            entry["priority_score"] = score
            entry["priority_breakdown"] = breakdown
            entry["recommended_techniques"] = self.select_techniques(entry, board)
            scored.append(entry)
        scored.sort(key=lambda h: h["priority_score"], reverse=True)
        return scored[:limit]

    def record_test(self, hypothesis_id: str, *, outcome: str, evidence: str, technique: str = "") -> dict[str, Any]:
        board = self._load_board()
        found = None
        for item in board.get("hypotheses") or []:
            if item.get("id") == hypothesis_id:
                found = item
                break
        if found is None:
            raise KeyError(f"hypothesis not found: {hypothesis_id}")
        found.setdefault("evidence", []).append(evidence)
        if technique and technique not in found.setdefault("techniques", []):
            found["techniques"].append(technique)
        found["phase"] = HypothesisPhase.TEST.value
        found["last_outcome"] = outcome
        found["updated_at"] = self._now()
        if outcome in NEGATIVE_OUTCOMES:
            found.setdefault("negative_count", 0)
            found["negative_count"] = int(found["negative_count"]) + 1
        self._append_history(board, HypothesisPhase.TEST, {"id": hypothesis_id, "outcome": outcome})
        if int(found.get("negative_count", 0)) >= 3 and found.get("status") == "open":
            found["status"] = "stopped"
            found["stop_reason"] = "testing lacks basis after repeated negative outcomes"
            self._append_history(board, HypothesisPhase.UPDATE, {"id": hypothesis_id, "status": "stopped"})
        self._save_board(board)
        return found

    def analyze(self, hypothesis_id: str, *, summary: str, supports: bool) -> dict[str, Any]:
        board = self._load_board()
        found = None
        for item in board.get("hypotheses") or []:
            if item.get("id") == hypothesis_id:
                found = item
                break
        if found is None:
            raise KeyError(f"hypothesis not found: {hypothesis_id}")
        found["analysis"] = {"summary": summary, "supports_hypothesis": supports, "at": self._now()}
        found["phase"] = HypothesisPhase.ANALYZE.value
        found["updated_at"] = self._now()
        if not supports and found.get("status") == "open":
            weak = int(found.get("weak_analysis_count", 0)) + 1
            found["weak_analysis_count"] = weak
            if weak >= 2:
                found["status"] = "stopped"
                found["stop_reason"] = "analysis does not support continued testing"
        self._append_history(board, HypothesisPhase.ANALYZE, {"id": hypothesis_id, "supports": supports})
        self._save_board(board)
        return found

    def update(self, hypothesis_id: str, *, status: str, note: str = "") -> dict[str, Any]:
        board = self._load_board()
        found = None
        for item in board.get("hypotheses") or []:
            if item.get("id") == hypothesis_id:
                found = item
                break
        if found is None:
            raise KeyError(f"hypothesis not found: {hypothesis_id}")
        found["status"] = status
        found["phase"] = HypothesisPhase.UPDATE.value
        found["updated_at"] = self._now()
        if note:
            found.setdefault("notes", []).append(note)
        self._append_history(board, HypothesisPhase.UPDATE, {"id": hypothesis_id, "status": status})
        self._save_board(board)
        return found

    def prune(self, *, min_score: int = 5) -> list[str]:
        board = self._load_board()
        kept: list[dict[str, Any]] = []
        stopped: list[str] = []
        for item in board.get("hypotheses") or []:
            score, _ = self._score_hypothesis(item, board)
            if score < min_score and item.get("status") == "open":
                item = dict(item)
                item["status"] = "stopped"
                item["stop_reason"] = "priority below threshold or lacking evidence basis"
                item["updated_at"] = self._now()
                stopped.append(str(item.get("id")))
            kept.append(item)
        board["hypotheses"] = kept
        self._append_history(board, HypothesisPhase.UPDATE, {"pruned": stopped})
        self._save_board(board)
        return stopped

    def list_hypotheses(self) -> list[dict[str, Any]]:
        return list(self._load_board().get("hypotheses") or [])

    def export_markdown_summary(self) -> Path:
        board = self._load_board()
        path = self.program_dir / "testing" / "hypotheses.md"
        lines = [
            "# Testing hypotheses",
            "",
            "_Generated by `hypothesis-engine.py prioritize`. Human edits are preserved below the marker._",
            "",
            "<!-- auto:begin -->",
        ]
        for item in board.get("hypotheses") or []:
            lines.append(f"## {item.get('id')} — {item.get('title')} ({item.get('status')})")
            lines.append(f"- Priority: {item.get('priority_score', 0)}")
            lines.append(f"- Class: {item.get('vuln_class')} | Target: {item.get('target')}")
            if item.get("recommended_techniques"):
                lines.append(f"- Techniques: {', '.join(item['recommended_techniques'])}")
            lines.append(f"- Rationale: {item.get('rationale')}")
            lines.append("")
        lines.append("<!-- auto:end -->")
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.is_file():
            existing = path.read_text(encoding="utf-8", errors="replace")
            if "<!-- auto:begin -->" in existing and "<!-- auto:end -->" in existing:
                prefix = existing.split("<!-- auto:begin -->", 1)[0]
                suffix = existing.split("<!-- auto:end -->", 1)[1]
                path.write_text(prefix + "\n".join(lines) + suffix, encoding="utf-8")
                return path
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path

