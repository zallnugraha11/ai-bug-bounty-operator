"""Declared-scope (direct target) support.

For targets that are NOT HackerOne programs — the researcher's own
assets or client engagements with written authorization — the operator
creates the same validated scope workspace from an explicit
researcher declaration instead of a HackerOne policy.

Fail-closed contract:
  * The caller MUST pass ``confirmed=True`` (the CLI requires the
    ``--i-confirm-authorized`` flag). Without an explicit declaration
    of ownership / written authorization, nothing is created.
  * Rule semantics are identical to API-derived scope: an exact
    ``example.com`` authorizes only the apex, ``*.example.com`` only
    subdomains, URL rules keep their path, IPs/CIDRs stay networks.
    Nothing is widened by inference.
  * Conservative testing defaults apply (2 rps, 5 concurrent, no brute
    force / DoS / social engineering / physical testing) until the
    researcher records stricter or asset-owner rules in the manifest.
  * Third-party assets reachable from a declared target are NOT in
    scope unless explicitly listed as targets.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .hackerone_models import normalize_asset_type

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def derive_slug(target: str) -> str:
    host = target.strip()
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/")[0].split(":")[0].strip("*.")
    slug = re.sub(r"[^a-z0-9-]+", "-", host.lower()).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)
    return slug[:63].strip("-") or "target"


def validate_slug(slug: str) -> str:
    slug = (slug or "").strip().lower()
    if not SLUG_RE.match(slug):
        raise ValueError(
            f"invalid slug {slug!r}: use lowercase letters, digits, hyphen (max 63 chars)"
        )
    return slug


def infer_asset_type(value: str) -> str:
    v = value.strip()
    if not v:
        return "other"
    if v.startswith("*."):
        return "wildcard"
    if "://" in v:
        return "url"
    # IP / CIDR must be tried before generic host/path handling.
    try:
        ipaddress.ip_network(v, strict=False)
        if "/" in v:
            return "cidr"
        ipaddress.ip_address(v)
        return "ip"
    except ValueError:
        pass
    if "/" in v:
        return "url"  # host/path rule such as example.com/api/*
    return normalize_asset_type("DOMAIN")


def _asset(value: str, *, declared_in_scope: bool) -> dict[str, Any]:
    return {
        "value": value.strip(),
        "type": infer_asset_type(value),
        "asset_identifier": value.strip(),
        "asset_type_raw": None,
        "structured_scope_id": None,
        # Declared scope: submittable to the client/owner (=in scope),
        # but there is no HackerOne bounty program.
        "eligible_for_bounty": False,
        "eligible_for_submission": True if declared_in_scope else False,
        "bounty_eligible": False,
        "max_severity": None,
        "instruction": None,
        "notes": (
            "Declared by researcher (direct target, not a HackerOne program)."
            if declared_in_scope
            else "Declared out-of-scope by researcher."
        ),
    }


def _program_url(targets: list[str]) -> str:
    first = targets[0].strip()
    if "://" in first:
        return first
    host = first.split("/")[0].lstrip("*").lstrip(".")
    return f"https://{host}"


def render_policy_markdown(
    *, name: str, targets: list[str], excludes: list[str], notes: list[str], retrieved_at: str
) -> str:
    lines = [
        f"# Declared scope — {name}",
        "",
        "- Mode: direct target (NOT a HackerOne program)",
        f"- Declared: {retrieved_at}",
        "- Authorization basis: researcher-declared ownership / written authorization",
        "",
        "> The researcher states they own the listed targets or hold written",
        "> authorization to test them. This file is the scope authority for",
        "> this engagement. Assets NOT listed here — including third-party",
        "> services reachable from listed targets — are out of scope.",
        "",
        "## Declared in-scope targets",
        "",
        *[f"- `{t}`" for t in targets],
        "",
        "## Declared out-of-scope",
        "",
        *([f"- `{t}`" for t in excludes] or ["- (none declared)"]),
        "",
        "## Conservative default constraints (until asset-owner rules are recorded)",
        "",
        "- 2 requests/second per host, 5 concurrent connections (tighten, never loosen silently)",
        "- No brute force, no denial of service, no social engineering, no physical testing",
        "- No data access beyond one minimal, researcher-controlled proof",
        "- Third-party/shared infrastructure is out of scope unless explicitly listed",
        "",
    ]
    if notes:
        lines += ["## Researcher notes", "", *[f"- {n}" for n in notes], ""]
    return "\n".join(lines)


def build_direct_manifest(
    *,
    slug: str,
    targets: list[str],
    excludes: list[str] | None = None,
    name: str | None = None,
    notes: list[str] | None = None,
    now: datetime | None = None,
) -> tuple[dict[str, Any], str]:
    """Build (manifest, policy_text). Caller must enforce confirmation."""
    slug = validate_slug(slug)
    clean_targets = [t.strip() for t in targets if t and t.strip()]
    if not clean_targets:
        raise ValueError("at least one --target is required")
    clean_excludes = [t.strip() for t in (excludes or []) if t and t.strip()]
    retrieved = now or _utc_now()
    retrieved_iso = _iso(retrieved)
    display_name = (name or slug).strip() or slug
    policy_text = render_policy_markdown(
        name=display_name, targets=clean_targets, excludes=clean_excludes,
        notes=notes or [], retrieved_at=retrieved_iso,
    )
    program_url = _program_url(clean_targets)
    unknowns = [
        "Direct-target mode: no HackerOne policy exists. Confirm asset-owner rules "
        "(testing techniques, rate limits, test accounts, notification) and record "
        "them in testing_rules before active testing; conservative defaults applied.",
        "Third-party/shared assets reachable from declared targets are out of scope "
        "unless explicitly listed as targets.",
    ] + [f"Researcher note: {n}" for n in (notes or [])]

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "program": {
            "handle": slug,
            "name": display_name,
            "url": program_url,
            "policy_url": program_url,
            "state": "declared_scope",
            "submission_state": "declared_by_operator",
            "safe_harbor": None,
        },
        "policy": {
            "source_url": program_url,
            "retrieved_at": retrieved_iso,
            "sha256": hashlib.sha256(policy_text.encode("utf-8")).hexdigest(),
            "text_path": "scope/policy.md",
            "raw_path": "scope/policy.md",
        },
        "scope": {
            "in_scope": [_asset(t, declared_in_scope=True) for t in clean_targets],
            "out_of_scope": [_asset(t, declared_in_scope=False) for t in clean_excludes],
        },
        "testing_rules": {
            "automated_testing": "restricted",
            "brute_force": "prohibited",
            "dos": "prohibited",
            "social_engineering": "prohibited",
            "physical": "prohibited",
            "file_upload": "restricted",
            "data_access": "restricted",
            "required_headers": [],
            "test_account_required": None,
            "prior_notification_required": None,
            "notes": [
                "Conservative declared-scope defaults. Tighten from asset-owner "
                "instructions; never loosen without recording the basis here.",
                *unknowns,
            ],
        },
        "rate_limits": {
            "requests_per_second": 2,
            "max_concurrency": 5,
            "source": "default",
            "notes": "Conservative default for declared targets.",
        },
        "credentials": {
            "required": None,
            "types": [],
            "notes": "Record test-account requirements from the asset owner; never store credentials here.",
        },
        "extracted_at": retrieved_iso,
        "confidence": "medium",
        "unknowns": unknowns,
        "sources": ["declared-by-operator (direct target; no HackerOne program involved)"],
        "declared_scope": {
            "source": "operator-declared",
            "authorization_basis": "ownership_or_written_authorization_declared_by_researcher",
            "confirmed_at": retrieved_iso,
            "hackerone_program": False,
        },
    }
    return manifest, policy_text


def write_direct_workspace(
    program_dir: Path,
    manifest: dict[str, Any],
    policy_text: str,
    *,
    slug: str,
) -> dict[str, Path]:
    """Create the program workspace (scaffold like new-program.sh) and
    write scope artifacts. Refuses to overwrite an existing manifest."""
    scope_dir = program_dir / "scope"
    manifest_path = scope_dir / "program-intelligence.json"
    if manifest_path.is_file():
        raise FileExistsError(f"refusing to overwrite existing manifest: {manifest_path}")

    for sub in ("scope", "recon", "attack-surface", "testing", "evidence",
                "findings/candidates", "findings/attack-paths", "reports"):
        (program_dir / sub).mkdir(parents=True, exist_ok=True)
    for sub in ("scope", "recon", "attack-surface", "testing", "evidence",
                "findings", "findings/candidates", "findings/attack-paths", "reports"):
        keep = program_dir / sub / ".gitkeep"
        keep.parent.mkdir(parents=True, exist_ok=True)
        if not keep.exists():
            keep.touch()

    paths: dict[str, Path] = {}
    (scope_dir / "policy.md").write_text(policy_text, encoding="utf-8")
    paths["policy"] = scope_dir / "policy.md"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    paths["manifest"] = manifest_path

    def _lines(assets: list[dict[str, Any]]) -> list[str]:
        return [str(a["value"]) for a in assets if str(a.get("value", "")).strip()]

    in_lines = _lines(manifest["scope"]["in_scope"])
    out_lines = _lines(manifest["scope"]["out_of_scope"])
    (scope_dir / "in-scope.txt").write_text("\n".join(in_lines) + ("\n" if in_lines else ""), encoding="utf-8")
    (scope_dir / "out-of-scope.txt").write_text("\n".join(out_lines) + ("\n" if out_lines else ""), encoding="utf-8")
    paths["in_scope"] = scope_dir / "in-scope.txt"
    paths["out_of_scope"] = scope_dir / "out-of-scope.txt"

    workspace_json = program_dir / "workspace.json"
    if not workspace_json.exists():
        workspace_json.write_text(
            json.dumps(
                {
                    "schema_version": "1.0",
                    "program_slug": slug,
                    "created_at": manifest["extracted_at"],
                    "status": "declared_scope_initialized",
                    "scope_gate": "scope/program-intelligence.json",
                    "mode": "declared_scope",
                    "active_testing_allowed": False,
                    "notes": (
                        "Direct-target workspace (no HackerOne program). "
                        "Set active_testing_allowed=true only after Program Intelligence "
                        "confirms testing rules and scope self-check passes."
                    ),
                },
                indent=2, sort_keys=True,
            ) + "\n",
            encoding="utf-8",
        )
        paths["workspace_json"] = workspace_json
    return paths
