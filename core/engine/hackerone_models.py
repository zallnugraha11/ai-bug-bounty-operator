"""Normalized HackerOne program model.

Turns raw JSON:API payloads from the official HackerOne Hacker API into
the operator's normalized program model (see
``core/bug-bounty/schemas/hackerone-program.schema.json`` and the
existing ``program-intelligence.schema.json`` manifest).

Scope semantics are deliberately fail-closed:

* An asset is in scope ONLY when ``eligible_for_submission`` is exactly
  ``True``. ``False`` or missing/unknown eligibility goes to
  out-of-scope; we never guess.
* ``eligible_for_bounty=False`` with ``eligible_for_submission=True``
  is in scope for research but flagged ``bounty_eligible=False`` so no
  agent may promote it as a bounty target.
* Asset types keep their raw API value (``asset_type_raw``) next to the
  normalized manifest ``type``. Wildcards, domains, URLs and IPs are
  never conflated: ``*.example.com`` stays a wildcard, ``example.com``
  stays an exact domain.
* Scope exclusions are report-category exclusions (e.g. "missing
  header"), NOT host rules. They are preserved verbatim and are never
  converted into out-of-scope asset rules.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any

# HackerOne asset_type -> operator manifest type. Unknown values map to
# "other" (raw value preserved) rather than being guessed into a type
# with different scope semantics.
ASSET_TYPE_MAP: dict[str, str] = {
    "URL": "url",
    "WILDCARD": "wildcard",
    "DOMAIN": "domain",
    "IP": "ip",
    "CIDR": "cidr",
    "APPLE_STORE": "mobile",
    "GOOGLE_PLAY": "mobile",
    "MOBILE_APP": "mobile",
    "API": "api",
    "SOURCE_CODE": "source",
    "OTHER": "other",
}

SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def normalize_asset_type(raw: str | None) -> str:
    if not raw:
        return "other"
    key = str(raw).strip().upper()
    if key in ASSET_TYPE_MAP:
        return ASSET_TYPE_MAP[key]
    lowered = key.lower()
    if lowered in ("url", "wildcard", "domain", "ip", "cidr", "api", "mobile", "source", "hardware", "other"):
        return lowered
    return "other"


def _attrs(item: dict[str, Any]) -> dict[str, Any]:
    attrs = item.get("attributes")
    return attrs if isinstance(attrs, dict) else {}


def _as_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


@dataclass(frozen=True)
class NormalizedAsset:
    """One structured scope, normalized. ``value`` is the scope-check
    rule text; semantics follow the asset type exactly."""

    structured_scope_id: str | None
    asset_identifier: str
    asset_type_raw: str | None
    type: str  # normalized manifest type
    eligible_for_bounty: bool | None
    eligible_for_submission: bool | None
    max_severity: str | None
    instruction: str | None
    created_at: str | None = None
    updated_at: str | None = None
    confidentiality_requirement: str | None = None
    integrity_requirement: str | None = None
    availability_requirement: str | None = None

    @property
    def value(self) -> str:
        """Rule text for scope-check.py -- the identifier as published,
        with only whitespace trimming. No wildcard/domain rewriting."""
        return self.asset_identifier.strip()

    @property
    def in_scope(self) -> bool:
        """Fail closed: only explicit submission eligibility is in scope."""
        return self.eligible_for_submission is True

    def to_manifest_asset(self) -> dict[str, Any]:
        notes: list[str] = []
        if self.instruction:
            notes.append(f"instruction: {self.instruction}")
        if self.eligible_for_bounty is False:
            notes.append("eligible_for_bounty=false: in scope for research, NOT a bounty target")
        if self.eligible_for_submission is not True:
            notes.append("eligible_for_submission is not true in HackerOne API; treated as out of scope (fail closed)")
        return {
            "value": self.value,
            "type": self.type,
            "asset_identifier": self.asset_identifier,
            "asset_type_raw": self.asset_type_raw,
            "structured_scope_id": self.structured_scope_id,
            "eligible_for_bounty": self.eligible_for_bounty,
            "eligible_for_submission": self.eligible_for_submission,
            "bounty_eligible": self.eligible_for_bounty is True,
            "max_severity": self.max_severity,
            "instruction": self.instruction,
            "updated_at": self.updated_at,
            "notes": " ".join(notes),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "structured_scope_id": self.structured_scope_id,
            "asset_identifier": self.asset_identifier,
            "value": self.value,
            "asset_type_raw": self.asset_type_raw,
            "type": self.type,
            "eligible_for_bounty": self.eligible_for_bounty,
            "eligible_for_submission": self.eligible_for_submission,
            "max_severity": self.max_severity,
            "instruction": self.instruction,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "confidentiality_requirement": self.confidentiality_requirement,
            "integrity_requirement": self.integrity_requirement,
            "availability_requirement": self.availability_requirement,
        }


@dataclass(frozen=True)
class ScopeExclusion:
    """A report-category exclusion from the scope_exclusions endpoint."""

    exclusion_id: str | None
    category: str | None
    details: str | None
    created_at: str | None = None
    updated_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.exclusion_id,
            "category": self.category,
            "details": self.details,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


@dataclass(frozen=True)
class Weakness:
    weakness_id: str | None
    name: str | None
    description: str | None
    external_id: str | None = None
    created_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.weakness_id,
            "name": self.name,
            "description": self.description,
            "external_id": self.external_id,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class NormalizedProgram:
    handle: str
    name: str | None
    program_id: str | None
    state: str | None
    submission_state: str | None
    policy: str | None
    currency: str | None = None
    triage_active: bool | None = None
    started_accepting_at: str | None = None
    offers_bounties: bool | None = None
    open_scope: bool | None = None
    fast_payments: bool | None = None
    gold_standard_safe_harbor: bool | None = None
    url: str | None = None
    policy_url: str | None = None
    last_updated_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "handle": self.handle,
            "name": self.name,
            "id": self.program_id,
            "url": self.url or (f"https://hackerone.com/{self.handle}" if self.handle else None),
            "policy_url": self.policy_url or (f"https://hackerone.com/{self.handle}/policy" if self.handle else None),
            "state": self.state,
            "submission_state": self.submission_state,
            "currency": self.currency,
            "triage_active": self.triage_active,
            "started_accepting_at": self.started_accepting_at,
            "offers_bounties": self.offers_bounties,
            "open_scope": self.open_scope,
            "fast_payments": self.fast_payments,
            "gold_standard_safe_harbor": self.gold_standard_safe_harbor,
            "safe_harbor": self.gold_standard_safe_harbor,
            "last_updated_at": self.last_updated_at,
        }


def parse_program(item: dict[str, Any]) -> NormalizedProgram:
    attrs = _attrs(item)
    handle = str(attrs.get("handle") or "")
    return NormalizedProgram(
        handle=handle,
        name=attrs.get("name"),
        program_id=str(item.get("id")) if item.get("id") is not None else None,
        state=attrs.get("state"),
        submission_state=attrs.get("submission_state"),
        policy=attrs.get("policy"),
        currency=attrs.get("currency"),
        triage_active=_as_bool(attrs.get("triage_active")),
        started_accepting_at=attrs.get("started_accepting_at"),
        offers_bounties=_as_bool(attrs.get("offers_bounties")),
        open_scope=_as_bool(attrs.get("open_scope")),
        fast_payments=_as_bool(attrs.get("fast_payments")),
        gold_standard_safe_harbor=_as_bool(attrs.get("gold_standard_safe_harbor")),
        last_updated_at=attrs.get("updated_at"),
    )


def parse_asset(item: dict[str, Any]) -> NormalizedAsset | None:
    attrs = _attrs(item)
    identifier = attrs.get("asset_identifier")
    if not identifier or not str(identifier).strip():
        return None  # an asset without an identifier can never authorize anything
    raw_type = attrs.get("asset_type")
    return NormalizedAsset(
        structured_scope_id=str(item.get("id")) if item.get("id") is not None else None,
        asset_identifier=str(identifier),
        asset_type_raw=str(raw_type) if raw_type is not None else None,
        type=normalize_asset_type(str(raw_type) if raw_type is not None else None),
        eligible_for_bounty=_as_bool(attrs.get("eligible_for_bounty")),
        eligible_for_submission=_as_bool(attrs.get("eligible_for_submission")),
        max_severity=str(attrs["max_severity"]).lower() if attrs.get("max_severity") else None,
        instruction=attrs.get("instruction"),
        created_at=attrs.get("created_at"),
        updated_at=attrs.get("updated_at"),
        confidentiality_requirement=attrs.get("confidentiality_requirement"),
        integrity_requirement=attrs.get("integrity_requirement"),
        availability_requirement=attrs.get("availability_requirement"),
    )


def parse_assets(items: list[dict[str, Any]]) -> list[NormalizedAsset]:
    out: list[NormalizedAsset] = []
    for item in items:
        asset = parse_asset(item)
        if asset is not None:
            out.append(asset)
    return out


def parse_exclusion(item: dict[str, Any]) -> ScopeExclusion:
    attrs = _attrs(item)
    return ScopeExclusion(
        exclusion_id=str(item.get("id")) if item.get("id") is not None else None,
        category=attrs.get("category"),
        details=attrs.get("details"),
        created_at=attrs.get("created_at"),
        updated_at=attrs.get("updated_at"),
    )


def parse_weakness(item: dict[str, Any]) -> Weakness:
    attrs = _attrs(item)
    return Weakness(
        weakness_id=str(item.get("id")) if item.get("id") is not None else None,
        name=attrs.get("name"),
        description=attrs.get("description"),
        external_id=attrs.get("external_id"),
        created_at=attrs.get("created_at"),
    )


def partition_assets(
    assets: list[NormalizedAsset],
) -> tuple[list[NormalizedAsset], list[NormalizedAsset]]:
    """(in_scope, out_of_scope) under fail-closed eligibility rules."""
    in_scope = [a for a in assets if a.in_scope]
    out_scope = [a for a in assets if not a.in_scope]
    return in_scope, out_scope


def group_by_asset_type(assets: list[NormalizedAsset]) -> dict[str, list[NormalizedAsset]]:
    groups: dict[str, list[NormalizedAsset]] = {}
    for asset in assets:
        key = asset.asset_type_raw or asset.type or "other"
        groups.setdefault(key, []).append(asset)
    return groups


def rule_value_for(asset: NormalizedAsset) -> str:
    """Scope-check rule text. Preserves the published identifier exactly
    (trimmed). Trailing-dot/case normalization is scope-check's job; we
    never widen ``example.com`` into a wildcard or vice versa."""
    return asset.value


def is_ip_network(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


_DOMAINish = re.compile(r"^(\*\.)?[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$", re.I)


def looks_like_host_rule(value: str) -> bool:
    return bool(_DOMAINish.match(value.strip())) or "://" in value or is_ip_network(value)
