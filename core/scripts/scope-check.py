#!/usr/bin/env python3
"""Scope gate for HackerOne program workspaces.

This is a fail-closed check. A target is allowed only when it matches at least
one in-scope rule AND does not match any out-of-scope rule.

Rule semantics (deliberately strict):
  example.com          -> exact host only
  *.example.com        -> subdomains only (not the apex)
  https://app.example.com/path/* -> URL prefix / glob match
  example.com/api/*    -> host + path prefix
  10.0.0.0/8           -> IP network
  *                    -> wildcard match (avoid unless the program says so)

A bare domain does NOT implicitly authorize its subdomains. If the policy means
"apex plus all subdomains", the Program Intelligence agent must record both
example.com and *.example.com. This avoids accidentally widening scope.
"""

from __future__ import annotations

import argparse
import fnmatch
import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

# Default maximum age of an API-derived HackerOne snapshot before the
# gate fails closed. Override per-check with --max-age-hours or per
# environment with BBO_SCOPE_MAX_AGE_HOURS; the manifest may carry its
# own snapshot_ttl_hours written by hackerone-api.py fetch-program.
DEFAULT_MAX_AGE_HOURS = 24.0

EXIT_IN_SCOPE = 0
EXIT_OUT_OF_SCOPE = 1
EXIT_MANIFEST_ERROR = 2


@dataclass
class Target:
    raw: str
    host: str
    url: str
    path: str
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None


def normalize_target(raw: str) -> Target:
    raw = raw.strip()
    if not raw:
        raise ValueError("empty target")

    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            raise ValueError(f"unsupported scheme: {parsed.scheme}")
        host = parsed.hostname or ""
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        url = parsed.geturl()
    elif raw.startswith("//"):
        parsed = urlparse("https:" + raw)
        host = parsed.hostname or ""
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        url = f"https://{host}{path}"
    else:
        parsed = urlparse("//" + raw)
        host = parsed.hostname or ""
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        url = f"https://{host}{path}" if host else raw

    host = host.strip().strip("[]").lower().rstrip(".")
    if not host:
        raise ValueError(f"cannot extract host from: {raw}")

    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        pass

    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        pass

    return Target(raw=raw, host=host, url=url, path=path, ip=ip_obj)


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    values: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # Inline comments after a rule ('*.example.com  # max_severity=high')
        # are metadata, not part of the rule (hackerone-api.py emits them).
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        if line:
            values.append(line)
    return values


def dedupe(values: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        value = value.strip()
        if value and value not in seen:
            seen.add(value)
            out.append(value)
    return out


def _parse_iso(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def manifest_snapshot_stale_reason(
    data: dict, *, max_age_hours: float | None = None
) -> str | None:
    """Fail-closed freshness gate for API-derived manifests.

    Only manifests carrying a ``hackerone`` block are judged; legacy
    hand-written manifests keep working unchanged. An API manifest is
    stale when its fetch failed, or its retrieved_at is missing /
    unparsable, or older than the TTL. The written snapshot is never
    treated as valid scope authorization once stale.
    """
    hackerone = data.get("hackerone")
    if not isinstance(hackerone, dict):
        return None
    if hackerone.get("fetch_status") not in (None, "ok"):
        return (
            "HackerOne API snapshot fetch_status is not ok "
            f"({hackerone.get('fetch_status')!r}); refusing to authorize (fail closed). "
            "Refresh: hackerone-api.py fetch-program <handle> --program-dir <dir>"
        )
    retrieved = hackerone.get("retrieved_at") or (data.get("policy") or {}).get("retrieved_at") \
        or data.get("extracted_at")
    dt = _parse_iso(retrieved)
    if dt is None:
        return (
            "HackerOne API snapshot has no parseable retrieved_at; "
            "refusing to authorize (fail closed). Refresh the snapshot first."
        )
    ttl = max_age_hours
    if ttl is None:
        env_ttl = os.environ.get("BBO_SCOPE_MAX_AGE_HOURS")
        try:
            ttl = float(env_ttl) if env_ttl else None
        except ValueError:
            ttl = None
    if ttl is None:
        raw_ttl = hackerone.get("snapshot_ttl_hours")
        ttl = float(raw_ttl) if isinstance(raw_ttl, (int, float)) and raw_ttl > 0 else DEFAULT_MAX_AGE_HOURS
    age_hours = (datetime.now(timezone.utc) - dt).total_seconds() / 3600.0
    if age_hours > ttl:
        return (
            f"HackerOne API snapshot is stale (age {age_hours:.1f}h exceeds "
            f"{ttl:g}h TTL, retrieved_at={retrieved}); refusing to authorize (fail closed). "
            "Refresh: hackerone-api.py fetch-program <handle> --program-dir <dir>"
        )
    return None


def load_rules(
    program_dir: Path, *, max_age_hours: float | None = None, allow_stale: bool = False
) -> tuple[list[str], list[str], Path | None]:
    in_rules: list[str] = []
    out_rules: list[str] = []
    manifest = program_dir / "scope" / "program-intelligence.json"

    if manifest.exists():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in {manifest}: {exc}") from exc
        if not allow_stale:
            stale = manifest_snapshot_stale_reason(data, max_age_hours=max_age_hours)
            if stale:
                raise ValueError(stale)
        scope = data.get("scope", {})
        for asset in scope.get("in_scope", []) or []:
            if isinstance(asset, dict) and asset.get("value"):
                # Defence in depth: an asset the API marked not eligible
                # for submission must never authorize anything, even if
                # a stale/hand-edited manifest lists it as in-scope.
                if asset.get("eligible_for_submission") is False:
                    out_rules.append(str(asset["value"]))
                    continue
                in_rules.append(str(asset["value"]))
            elif isinstance(asset, str):
                in_rules.append(asset)
        for asset in scope.get("out_of_scope", []) or []:
            if isinstance(asset, dict) and asset.get("value"):
                out_rules.append(str(asset["value"]))
            elif isinstance(asset, str):
                out_rules.append(asset)

    # Text files are also accepted and are unioned with the JSON manifest.
    in_rules.extend(read_lines(program_dir / "scope" / "in-scope.txt"))
    out_rules.extend(read_lines(program_dir / "scope" / "out-of-scope.txt"))

    return dedupe(in_rules), dedupe(out_rules), manifest if manifest.exists() else None


def match_host(host: str, rule: str) -> bool:
    rule = rule.strip().lower().rstrip(".")
    if not rule:
        return False

    if rule == "*":
        return True

    if rule.startswith("*."):
        suffix = rule[2:]
        return host.endswith("." + suffix) and host != suffix

    if "*" in rule or "?" in rule or "[" in rule:
        return fnmatch.fnmatchcase(host, rule)

    return host == rule


def match_rule(target: Target, rule: str) -> bool:
    rule = rule.strip()
    if not rule:
        return False

    # URL rule (scheme + host + optional path)
    if re.match(r"^https?://", rule, re.I):
        normalized_rule = rule.rstrip()
        # A URL rule with no path beyond "/" (the shape HackerOne
        # structured scopes publish, e.g. https://api.example.com)
        # means the whole host. Without this, an out-of-scope URL
        # asset would fail to match https://host/ and fail OPEN
        # against a broader wildcard. Compare by host in that case.
        try:
            rule_host = urlparse(normalized_rule).hostname or ""
            rule_path = urlparse(normalized_rule).path or ""
        except ValueError:
            rule_host, rule_path = "", ""
        if rule_host and rule_path in ("", "/") and "*" not in normalized_rule:
            return match_host(target.host, rule_host)
        if fnmatch.fnmatchcase(target.url, normalized_rule):
            return True
        # Trailing-slash equivalence: https://host/api == https://host/api/
        if fnmatch.fnmatchcase(target.url.rstrip("/"), normalized_rule.rstrip("/")):
            return True
        # Allow a rule ending in /* to match the bare host path too.
        if normalized_rule.endswith("/*"):
            base = normalized_rule[:-2]
            return target.url == base or target.url.rstrip("/") == base or target.url.startswith(base + "/")
        return False

    # IP network (must run before the generic host/path branch because CIDRs
    # contain a slash).
    try:
        network = ipaddress.ip_network(rule, strict=False)
        return target.ip is not None and target.ip in network
    except ValueError:
        pass

    # Host/path rule such as example.com/api/*
    if "/" in rule and not rule.startswith("*.") and not rule.startswith("//"):
        host_part, path_part = rule.split("/", 1)
        if not match_host(target.host, host_part):
            return False
        request_path = target.path.lstrip("/")
        path_part = path_part.lstrip("/")
        return request_path == path_part or request_path.startswith(path_part.rstrip("*"))

    return match_host(target.host, rule)


def evaluate(
    program_dir: Path,
    raw_target: str,
    *,
    max_age_hours: float | None = None,
    allow_stale: bool = False,
) -> dict:
    in_rules, out_rules, manifest = load_rules(
        program_dir, max_age_hours=max_age_hours, allow_stale=allow_stale
    )
    if not in_rules:
        return {
            "target": raw_target,
            "in_scope": False,
            "error": "no in-scope rules found (scope/program-intelligence.json or scope/in-scope.txt)",
            "manifest": str(manifest) if manifest else None,
        }

    target = normalize_target(raw_target)
    matched_in = [rule for rule in in_rules if match_rule(target, rule)]
    matched_out = [rule for rule in out_rules if match_rule(target, rule)]

    allowed = bool(matched_in) and not matched_out
    reason = (
        "out-of-scope rule overrides in-scope match"
        if matched_out and matched_in
        else "no in-scope match"
        if not matched_in
        else "matched in-scope rule"
    )

    return {
        "target": raw_target,
        "normalized": {
            "host": target.host,
            "url": target.url,
            "path": target.path,
            "ip": str(target.ip) if target.ip else None,
        },
        "in_scope": allowed,
        "reason": reason,
        "matched_in": matched_in,
        "matched_out": matched_out,
        "manifest": str(manifest) if manifest else None,
        "rules": {"in": len(in_rules), "out": len(out_rules)},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Fail-closed HackerOne scope check")
    parser.add_argument("program_dir", type=Path, help="Program workspace directory")
    parser.add_argument("target", help="Host, URL, or IP to check")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    parser.add_argument("--max-age-hours", type=float, default=None,
                        help="Max age of an API-derived HackerOne snapshot before failing closed "
                             f"(default: manifest snapshot_ttl_hours, else {DEFAULT_MAX_AGE_HOURS:g}h)")
    parser.add_argument("--allow-stale", action="store_true",
                        help="Explicit operator override: skip the snapshot freshness gate "
                             "(recorded in output; never use to authorize testing on stale scope)")
    args = parser.parse_args()

    program_dir = args.program_dir.expanduser().resolve()
    try:
        result = evaluate(
            program_dir, args.target,
            max_age_hours=args.max_age_hours, allow_stale=args.allow_stale,
        )
        if args.allow_stale:
            result["allow_stale_override"] = True
    except Exception as exc:  # noqa: BLE001 - CLI must fail closed
        result = {
            "target": args.target,
            "in_scope": False,
            "error": str(exc),
        }

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        status = "IN_SCOPE" if result.get("in_scope") else "OUT_OF_SCOPE"
        print(f"{status}: {result.get('target')}")
        if result.get("error"):
            print(f"ERROR: {result['error']}")
        else:
            normalized = result.get("normalized", {})
            print(f"HOST: {normalized.get('host')}")
            print(f"REASON: {result.get('reason')}")
            if result.get("matched_in"):
                print("MATCHED_IN: " + ", ".join(result["matched_in"]))
            if result.get("matched_out"):
                print("MATCHED_OUT: " + ", ".join(result["matched_out"]))

    if result.get("error"):
        return EXIT_MANIFEST_ERROR
    return EXIT_IN_SCOPE if result.get("in_scope") else EXIT_OUT_OF_SCOPE


if __name__ == "__main__":
    sys.exit(main())
