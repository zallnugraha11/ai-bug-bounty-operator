"""Program Intelligence orchestration over the HackerOne API.

This module is the ONLY component allowed to talk to the HackerOne API.
Other agents receive the normalized snapshot it writes under
``<program-dir>/scope/`` (``program-intelligence.json`` is the
authoritative handoff). No other agent calls the API directly.

Fail-closed behaviour:
  * All pages are fetched BEFORE anything is written. If any fetch
    fails, the previous manifest is left untouched and the caller gets
    an exception; ``scope-check.py`` additionally refuses to authorize
    anything from a stale snapshot (see SNAPSHOT_TTL_HOURS).
  * Assets not explicitly ``eligible_for_submission=true`` never enter
    ``in_scope``.
  * ``eligible_for_bounty=false`` assets stay research-visible but are
    flagged so they are never promoted as bounty targets.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .hackerone_client import HackerOneClient
from .hackerone_models import (
    NormalizedAsset,
    NormalizedProgram,
    ScopeExclusion,
    Weakness,
    group_by_asset_type,
    parse_assets,
    parse_exclusion,
    parse_program,
    parse_weakness,
    partition_assets,
)

SCHEMA_VERSION = "1.0"
# A HackerOne scope snapshot older than this must not authorize testing.
# Refresh with: hackerone-api.py fetch-program <handle> --program-dir <dir>
SNAPSHOT_TTL_HOURS = 24.0

SOURCE_API = "https://api.hackerone.com/v1/hackers/programs/{handle}"


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def snapshot_age_hours(manifest: dict[str, Any], *, now: datetime | None = None) -> float | None:
    """Age of the HackerOne snapshot in hours, or None if unknown.
    Unknown age is treated by callers as stale (fail closed)."""
    hackerone = manifest.get("hackerone") if isinstance(manifest.get("hackerone"), dict) else {}
    retrieved = hackerone.get("retrieved_at") or (manifest.get("policy") or {}).get("retrieved_at") \
        or manifest.get("extracted_at")
    dt = _parse_iso(retrieved if isinstance(retrieved, str) else None)
    if dt is None:
        return None
    return max(0.0, ((now or _utc_now()) - dt).total_seconds() / 3600.0)


def snapshot_is_stale(
    manifest: dict[str, Any],
    *,
    now: datetime | None = None,
    ttl_hours: float = SNAPSHOT_TTL_HOURS,
) -> bool:
    """True when the manifest carries a HackerOne snapshot that is
    missing, failed, or older than the TTL. Manifests without any
    HackerOne block (hand-written/HTML-derived) are NOT judged here --
    return False so legacy workspaces keep working; scope-check only
    applies staleness to API-derived manifests."""
    hackerone = manifest.get("hackerone")
    if not isinstance(hackerone, dict):
        return False
    if hackerone.get("fetch_status") not in (None, "ok"):
        return True
    ttl = hackerone.get("snapshot_ttl_hours")
    effective_ttl = float(ttl) if isinstance(ttl, (int, float)) and ttl > 0 else ttl_hours
    age = snapshot_age_hours(manifest, now=now)
    return age is None or age > effective_ttl


class ProgramSnapshot:
    """Everything fetched for one program, kept together so a partial
    fetch can never be written as if it were complete."""

    def __init__(
        self,
        *,
        program: NormalizedProgram,
        assets: list[NormalizedAsset],
        exclusions: list[ScopeExclusion],
        weaknesses: list[Weakness],
        raw_program: dict[str, Any],
        raw_scopes: list[dict[str, Any]],
        raw_exclusions: list[dict[str, Any]],
        raw_weaknesses: list[dict[str, Any]],
        retrieved_at: datetime,
    ) -> None:
        self.program = program
        self.assets = assets
        self.exclusions = exclusions
        self.weaknesses = weaknesses
        self.raw_program = raw_program
        self.raw_scopes = raw_scopes
        self.raw_exclusions = raw_exclusions
        self.raw_weaknesses = raw_weaknesses
        self.retrieved_at = retrieved_at


def fetch_program_snapshot(client: HackerOneClient, handle: str) -> ProgramSnapshot:
    """Fetch program + structured scopes + exclusions + weaknesses.

    Raises HackerOneError subclasses on any failure; nothing is
    written anywhere by this function.
    """
    retrieved_at = _utc_now()
    raw_program = client.get_program(handle)
    program = parse_program(raw_program)
    raw_scopes = client.list_structured_scopes(program.handle or handle)
    raw_exclusions = client.list_scope_exclusions(program.handle or handle)
    raw_weaknesses = client.list_weaknesses(program.handle or handle)
    return ProgramSnapshot(
        program=program,
        assets=parse_assets(raw_scopes),
        exclusions=[parse_exclusion(i) for i in raw_exclusions],
        weaknesses=[parse_weakness(i) for i in raw_weaknesses],
        raw_program=raw_program,
        raw_scopes=raw_scopes,
        raw_exclusions=raw_exclusions,
        raw_weaknesses=raw_weaknesses,
        retrieved_at=retrieved_at,
    )


def build_manifest(
    snapshot: ProgramSnapshot,
    *,
    ttl_hours: float = SNAPSHOT_TTL_HOURS,
    policy_text_path: str = "scope/policy.md",
    raw_policy_path: str = "scope/api-program.json",
) -> dict[str, Any]:
    """Build the program-intelligence manifest (schema 1.0 + hackerone
    extension). Policy text comes from the API ``policy`` attribute;
    the workspace ``policy.md`` is derived from it verbatim."""
    program = snapshot.program
    policy_text = program.policy or ""
    policy_sha = hashlib.sha256(policy_text.encode("utf-8")).hexdigest()
    retrieved_iso = _iso(snapshot.retrieved_at)

    in_scope, out_scope = partition_assets(snapshot.assets)
    groups = group_by_asset_type(snapshot.assets)

    unknowns: list[str] = []
    if not policy_text.strip():
        unknowns.append("HackerOne API returned an empty program policy; re-check the program page before testing.")
    if not in_scope:
        unknowns.append("No structured scope is eligible_for_submission=true; active testing must stop.")
    for asset in snapshot.assets:
        if asset.eligible_for_submission is None:
            unknowns.append(
                f"structured scope {asset.structured_scope_id} ({asset.asset_identifier}) has no "
                "eligible_for_submission flag; treated as out of scope (fail closed)."
            )

    exclusion_notes = [
        f"Scope exclusion [{e.category or 'uncategorized'}]: {e.details or ''}".strip()
        for e in snapshot.exclusions
    ]

    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "program": {
            "handle": program.handle,
            "name": program.name or program.handle,
            "url": program.url or f"https://hackerone.com/{program.handle}",
            "policy_url": program.policy_url or f"https://hackerone.com/{program.handle}/policy",
            "state": program.state,
            "submission_state": program.submission_state,
            "currency": program.currency,
            "triage_active": program.triage_active,
            "started_accepting_at": program.started_accepting_at,
            "offers_bounties": program.offers_bounties,
            "open_scope": program.open_scope,
            "fast_payments": program.fast_payments,
            "gold_standard_safe_harbor": program.gold_standard_safe_harbor,
            "safe_harbor": program.gold_standard_safe_harbor,
        },
        "policy": {
            "source_url": program.policy_url or f"https://hackerone.com/{program.handle}/policy",
            "retrieved_at": retrieved_iso,
            "sha256": policy_sha,
            "text_path": policy_text_path,
            "raw_path": raw_policy_path,
        },
        "scope": {
            "in_scope": [a.to_manifest_asset() for a in in_scope],
            "out_of_scope": [a.to_manifest_asset() for a in out_scope],
        },
        "testing_rules": {
            # Structured scopes carry no testing-technique rules; the
            # policy prose remains authoritative for these fields and
            # the Program Intelligence agent fills them from policy.md.
            "automated_testing": "unknown",
            "brute_force": "unknown",
            "dos": "unknown",
            "social_engineering": "unknown",
            "physical": "unknown",
            "file_upload": "unknown",
            "data_access": "unknown",
            "required_headers": [],
            "test_account_required": None,
            "prior_notification_required": None,
            "notes": exclusion_notes + [
                "Derived from HackerOne API structured scopes; testing_rules must be "
                "confirmed against scope/policy.md before active testing."
            ],
        },
        "rate_limits": {
            "requests_per_second": 2,
            "max_concurrency": 5,
            "source": "default",
            "notes": "Conservative default; tighten (never loosen) from the program policy.",
        },
        "credentials": {
            "required": None,
            "types": [],
            "notes": "Confirm from policy.md; HackerOne API credentials are never recorded here.",
        },
        "extracted_at": retrieved_iso,
        "confidence": "high" if (in_scope and policy_text.strip()) else "low",
        "unknowns": unknowns,
        "sources": [
            SOURCE_API.format(handle=program.handle),
            f"https://api.hackerone.com/v1/hackers/programs/{program.handle}/structured_scopes",
            f"https://api.hackerone.com/v1/hackers/programs/{program.handle}/scope_exclusions",
            f"https://api.hackerone.com/v1/hackers/programs/{program.handle}/weaknesses",
        ],
        "hackerone": {
            "source": "official HackerOne Hacker API (read-only)",
            "fetch_status": "ok",
            "retrieved_at": retrieved_iso,
            "snapshot_ttl_hours": ttl_hours,
            "program_last_updated_at": program.last_updated_at,
            "policy_sha256": policy_sha,
            "counts": {
                "structured_scopes_total": len(snapshot.assets),
                "in_scope": len(in_scope),
                "out_of_scope": len(out_scope),
                "bounty_eligible_in_scope": sum(1 for a in in_scope if a.eligible_for_bounty is True),
                "scope_exclusions": len(snapshot.exclusions),
                "weaknesses": len(snapshot.weaknesses),
            },
            "assets_by_type": {k: len(v) for k, v in sorted(groups.items())},
            "scope_exclusions": [e.to_dict() for e in snapshot.exclusions],
            "weaknesses": [w.to_dict() for w in snapshot.weaknesses],
            "structured_scopes": [a.to_dict() for a in snapshot.assets],
        },
    }
    return manifest


def render_policy_markdown(snapshot: ProgramSnapshot) -> str:
    program = snapshot.program
    header = [
        f"# {program.name or program.handle} — HackerOne program policy",
        "",
        f"- Handle: `{program.handle}`",
        f"- URL: {program.url}",
        f"- Policy URL: {program.policy_url}",
        f"- State: {program.state} (submission_state: {program.submission_state})",
        f"- Retrieved (API): {_iso(snapshot.retrieved_at)}",
        f"- Source: official HackerOne Hacker API, GET /v1/hackers/programs/{program.handle}",
        "",
        "> This file is the API `policy` attribute, reproduced verbatim below",
        "> the metadata header. The API snapshot is authoritative for scope;",
        "> if the program page policy differs, stop and re-fetch (fail closed).",
        "",
        "## Policy (verbatim from HackerOne API)",
        "",
        program.policy or "(empty policy returned by API — see unknowns in program-intelligence.json)",
        "",
    ]
    return "\n".join(header)


def write_workspace(program_dir: Path, snapshot: ProgramSnapshot, manifest: dict[str, Any]) -> dict[str, Path]:
    """Write scope/* artifacts. Called only after a fully successful
    fetch, so a failed refresh never clobbers the last good manifest."""
    scope_dir = program_dir / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)

    paths: dict[str, Path] = {}
    policy_md = render_policy_markdown(snapshot)
    (scope_dir / "policy.md").write_text(policy_md, encoding="utf-8")
    paths["policy"] = scope_dir / "policy.md"

    manifest_path = scope_dir / "program-intelligence.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    paths["manifest"] = manifest_path

    def _rule_lines(assets: list[dict[str, Any]]) -> list[str]:
        lines: list[str] = []
        for asset in assets:
            value = str(asset.get("value", "")).strip()
            if not value:
                continue
            notes = []
            if asset.get("asset_identifier") and asset["asset_identifier"] != value:
                notes.append(f"id={asset['asset_identifier']}")
            if asset.get("eligible_for_bounty") is False:
                notes.append("not-bounty-eligible")
            if asset.get("max_severity"):
                notes.append(f"max_severity={asset['max_severity']}")
            suffix = f"  # {' '.join(notes)}" if notes else ""
            lines.append(f"{value}{suffix}")
        return lines

    in_lines = _rule_lines(manifest["scope"]["in_scope"])
    out_lines = _rule_lines(manifest["scope"]["out_of_scope"])
    (scope_dir / "in-scope.txt").write_text("\n".join(in_lines) + ("\n" if in_lines else ""), encoding="utf-8")
    (scope_dir / "out-of-scope.txt").write_text("\n".join(out_lines) + ("\n" if out_lines else ""), encoding="utf-8")
    paths["in_scope"] = scope_dir / "in-scope.txt"
    paths["out_of_scope"] = scope_dir / "out-of-scope.txt"

    # Raw API payloads (no credentials are ever part of a response).
    raw_map = {
        "api-program.json": snapshot.raw_program,
        "api-structured-scopes.json": {"data": snapshot.raw_scopes},
        "api-scope-exclusions.json": {"data": snapshot.raw_exclusions},
        "api-weaknesses.json": {"data": snapshot.raw_weaknesses},
    }
    for name, payload in raw_map.items():
        (scope_dir / name).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths[name] = scope_dir / name

    snapshot_doc = {
        "schema_version": SCHEMA_VERSION,
        "source": "official HackerOne Hacker API (read-only)",
        "handle": snapshot.program.handle,
        "retrieved_at": _iso(snapshot.retrieved_at),
        "snapshot_ttl_hours": SNAPSHOT_TTL_HOURS,
        "fetch_status": "ok",
        "policy_sha256": manifest["policy"]["sha256"],
        "program": snapshot.program.to_dict(),
        "structured_scopes": [a.to_dict() for a in snapshot.assets],
        "scope_exclusions": [e.to_dict() for e in snapshot.exclusions],
        "weaknesses": [w.to_dict() for w in snapshot.weaknesses],
    }
    snap_path = scope_dir / "hackerone-snapshot.json"
    snap_path.write_text(json.dumps(snapshot_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    paths["snapshot"] = snap_path
    return paths


def write_fetch_error(program_dir: Path, handle: str, error: str) -> Path:
    """Record a failed refresh (redacted) without touching the manifest.
    scope-check fails closed on staleness once the TTL passes."""
    scope_dir = program_dir / "scope"
    scope_dir.mkdir(parents=True, exist_ok=True)
    path = scope_dir / "hackerone-fetch-error.json"
    doc = {
        "schema_version": SCHEMA_VERSION,
        "handle": handle,
        "attempted_at": _iso(_utc_now()),
        "fetch_status": "failed",
        "error": error,
        "note": "Previous manifest left untouched; treat scope as stale once snapshot TTL passes.",
    }
    existing = ""
    if path.is_file():
        existing = path.read_text(encoding="utf-8", errors="replace")
    path.write_text(existing + json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
    return path


def normalized_program_document(
    snapshot: ProgramSnapshot,
) -> dict[str, Any]:
    """The normalized program model handed to other agents (internal
    handoff; agents never call the HackerOne API themselves)."""
    in_scope, out_scope = partition_assets(snapshot.assets)
    groups = group_by_asset_type(snapshot.assets)
    return {
        "schema_version": SCHEMA_VERSION,
        "retrieved_at": _iso(snapshot.retrieved_at),
        "program": {
            **snapshot.program.to_dict(),
            "policy": snapshot.program.policy,
        },
        "scope": {
            "in_scope": [a.to_dict() for a in in_scope],
            "out_of_scope": [a.to_dict() for a in out_scope],
            "assets_by_type": {
                name: [a.to_dict() for a in items] for name, items in sorted(groups.items())
            },
        },
        "scope_exclusions": [e.to_dict() for e in snapshot.exclusions],
        "weaknesses": [w.to_dict() for w in snapshot.weaknesses],
    }
