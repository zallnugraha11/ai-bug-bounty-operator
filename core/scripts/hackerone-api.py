#!/usr/bin/env python3
"""Read-only HackerOne Hacker API CLI (official API integration).

This is the ONLY entry point allowed to call the HackerOne API, and it
is invoked by the Program Intelligence phase. Other agents consume the
normalized files written under ``<program-dir>/scope/``; they never
call the API (and never see credentials).

Credentials (environment only, HTTP Basic Auth):
    H1_USERNAME, H1_API_TOKEN
Legacy aliases HACKERONE_API_USERNAME / HACKERONE_API_TOKEN also work.

Read-only guarantee: every command is a GET. There is no report
submission, no program/scope modification, no credential operation.

Examples:
    hackerone-api.py auth-check
    hackerone-api.py programs --handle acme
    hackerone-api.py program acme
    hackerone-api.py structured-scopes acme
    hackerone-api.py scope-exclusions acme
    hackerone-api.py weaknesses acme
    hackerone-api.py fetch-program acme --program-dir ~/Documents/hunt/hackerone/acme

Exit codes: 0 ok | 2 config/usage (incl. missing credentials) |
            3 program not found | 4 rate-limited/auth |
            5 API unavailable / fetch failed (fail closed)

Offline testing: ``--mock-dir DIR`` serves canned API JSON files
instead of the network (no credentials needed). File naming:
programs.json, program.json | program-<handle>.json,
structured_scopes[-page<N>].json, scope_exclusions.json,
weaknesses[-page<N>].json  (a ``-page<N>`` file wins over the base file
for that page). Mock mode never touches the network.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from _engine_bootstrap import bootstrap

    bootstrap()
except Exception:  # pragma: no cover - bootstrap is best-effort path fix
    pass

# The shared bootstrap inserts candidates in an order that can let an
# older installed copy (~/.bug-bounty-operator/core) shadow this repo's
# engine. Prefer the core directory that actually contains this script
# (repo checkout or installed core), then the installed core fallback
# (workspace bin/ copies), so hackerone_client is always resolvable.
_script_dir = Path(__file__).resolve().parent
for _candidate in (
    _script_dir.parent,
    _script_dir,
    Path.home() / ".bug-bounty-operator" / "core",
):
    if (_candidate / "engine" / "hackerone_client.py").is_file():
        if str(_candidate) in sys.path:
            sys.path.remove(str(_candidate))
        sys.path.insert(0, str(_candidate))
        break

from engine.hackerone_client import (  # noqa: E402
    DEFAULT_PAGE_SIZE,
    FileCache,
    HackerOneAuthError,
    HackerOneClient,
    HackerOneConfigError,
    HackerOneError,
    HackerOneNotFoundError,
    HackerOneRateLimitError,
    HackerOneUnavailableError,
    credentials_present,
    load_credentials,
    validate_handle,
)
from engine.hackerone_models import (  # noqa: E402
    parse_assets,
    parse_exclusion,
    parse_program,
    parse_weakness,
)
from engine.program_intelligence import (  # noqa: E402
    SNAPSHOT_TTL_HOURS,
    build_manifest,
    fetch_program_snapshot,
    normalized_program_document,
    write_fetch_error,
    write_workspace,
)

EXIT_OK = 0
EXIT_CONFIG = 2
EXIT_NOT_FOUND = 3
EXIT_AUTH_OR_RATE = 4
EXIT_UNAVAILABLE = 5


def _emit(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _program_summary(item: dict[str, Any], *, include_policy: bool = False) -> dict[str, Any]:
    program = parse_program(item)
    doc = program.to_dict()
    if include_policy:
        doc["policy"] = program.policy
    else:
        doc["policy_sha256"] = hashlib.sha256((program.policy or "").encode()).hexdigest()
        doc["policy_length"] = len(program.policy or "")
    return doc


class MockTransport:
    """File-backed transport for offline tests. Maps API paths to
    fixture JSON files; never touches the network and ignores auth."""

    def __init__(self, mock_dir: Path) -> None:
        self.mock_dir = mock_dir

    def __call__(self, method: str, url: str, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        from urllib.parse import parse_qs, urlparse

        parsed = urlparse(url)
        path = parsed.path
        page_values = parse_qs(parsed.query).get("page[number]", ["1"])
        try:
            page = int(page_values[0])
        except (TypeError, ValueError):
            page = 1
        candidates: list[str] = []
        if path.endswith("/structured_scopes"):
            candidates = [f"structured_scopes-page{page}.json", "structured_scopes.json"]
        elif path.endswith("/scope_exclusions"):
            candidates = ["scope_exclusions.json"]
        elif path.endswith("/weaknesses"):
            candidates = [f"weaknesses-page{page}.json", "weaknesses.json"]
        elif path == "/v1/hackers/programs":
            candidates = [f"programs-page{page}.json", "programs.json"]
        elif path.startswith("/v1/hackers/programs/"):
            handle = path.rsplit("/", 1)[-1]
            candidates = [f"program-{handle}.json", "program.json"]
        for name in candidates:
            fixture = self.mock_dir / name
            if fixture.is_file():
                return 200, {"content-type": "application/json"}, fixture.read_bytes()
        return 404, {"content-type": "application/json"}, b'{"errors":[{"detail":"mock fixture not found"}]}'


def make_client(args: argparse.Namespace) -> HackerOneClient:
    if getattr(args, "mock_dir", None):
        # Dummy in-memory credentials for signing mock requests only.
        from engine.hackerone_client import HackerOneCredentials

        return HackerOneClient(
            credentials=HackerOneCredentials(username="mock", token="mock-token"),
            transport=MockTransport(Path(args.mock_dir)),
        )
    cache = None
    if getattr(args, "program_dir", None) and not getattr(args, "no_cache", False):
        cache = FileCache(
            Path(args.program_dir) / "scope" / ".hackerone-cache",
            ttl_seconds=float(getattr(args, "cache_ttl", 3600) or 3600),
        )
    # Fail fast on missing credentials before any request.
    load_credentials()
    return HackerOneClient(cache=cache)


def cmd_auth_check(args: argparse.Namespace) -> int:
    if getattr(args, "mock_dir", None):
        _emit({"credentials_present": True, "source": "mock (--mock-dir)", "api_reachable": True})
        return EXIT_OK
    if not credentials_present():
        _emit({
            "credentials_present": False,
            "api_reachable": False,
            "error": "H1_USERNAME / H1_API_TOKEN not set (no request sent)",
        })
        return EXIT_CONFIG
    client = make_client(args)
    client.list_programs(page_size=1, max_pages=1)
    _emit({"credentials_present": True, "source": "environment", "api_reachable": True})
    return EXIT_OK


def cmd_programs(args: argparse.Namespace) -> int:
    client = make_client(args)
    items = client.list_programs(page_size=args.page_size, max_pages=args.max_pages)
    summaries = [_program_summary(i, include_policy=args.include_policy) for i in items]
    if args.handle:
        needle = args.handle.lower()
        summaries = [s for s in summaries if needle in (s.get("handle") or "").lower()
                     or needle in (s.get("name") or "").lower()]
    _emit({"count": len(summaries), "programs": summaries})
    return EXIT_OK


def cmd_program(args: argparse.Namespace) -> int:
    client = make_client(args)
    item = client.get_program(args.handle)
    _emit(_program_summary(item, include_policy=args.include_policy))
    return EXIT_OK


def cmd_structured_scopes(args: argparse.Namespace) -> int:
    client = make_client(args)
    items = client.list_structured_scopes(args.handle, page_size=args.page_size, max_pages=args.max_pages)
    assets = parse_assets(items)
    _emit({
        "handle": validate_handle(args.handle),
        "count": len(assets),
        "assets": [a.to_dict() for a in assets],
    })
    return EXIT_OK


def cmd_scope_exclusions(args: argparse.Namespace) -> int:
    client = make_client(args)
    items = client.list_scope_exclusions(args.handle)
    _emit({
        "handle": validate_handle(args.handle),
        "count": len(items),
        "scope_exclusions": [parse_exclusion(i).to_dict() for i in items],
    })
    return EXIT_OK


def cmd_weaknesses(args: argparse.Namespace) -> int:
    client = make_client(args)
    items = client.list_weaknesses(args.handle, page_size=args.page_size, max_pages=args.max_pages)
    _emit({
        "handle": validate_handle(args.handle),
        "count": len(items),
        "weaknesses": [parse_weakness(i).to_dict() for i in items],
    })
    return EXIT_OK


def cmd_fetch_program(args: argparse.Namespace) -> int:
    handle = validate_handle(args.handle)
    program_dir = Path(args.program_dir).expanduser().resolve()
    client: HackerOneClient | None = None
    try:
        client = make_client(args)
        snapshot = fetch_program_snapshot(client, handle)
    except (HackerOneAuthError, HackerOneRateLimitError):
        raise
    except HackerOneError as exc:
        message = client.redact(str(exc)) if client is not None else str(exc)
        write_fetch_error(program_dir, handle, message)
        raise
    manifest = build_manifest(snapshot, ttl_hours=SNAPSHOT_TTL_HOURS)
    paths = write_workspace(program_dir, snapshot, manifest)
    doc = normalized_program_document(snapshot)
    _emit({
        "handle": handle,
        "fetch_status": "ok",
        "counts": manifest["hackerone"]["counts"],
        "assets_by_type": manifest["hackerone"]["assets_by_type"],
        "artifacts": {k: str(v) for k, v in sorted(paths.items())},
        "normalized": {
            "program": doc["program"]["handle"],
            "in_scope": len(doc["scope"]["in_scope"]),
            "out_of_scope": len(doc["scope"]["out_of_scope"]),
            "scope_exclusions": len(doc["scope_exclusions"]),
            "weaknesses": len(doc["weaknesses"]),
        },
        "next_step": "Program Intelligence must confirm testing_rules/rate_limits from scope/policy.md, then run scope-check self-tests.",
    })
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only HackerOne Hacker API CLI (Program Intelligence only)"
    )
    parser.add_argument("--mock-dir", type=Path, default=None,
                        help="Offline test mode: serve fixtures from DIR, no network/credentials")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("auth-check", help="Verify env credentials against GET /v1/hackers/programs (page size 1)")
    p.set_defaults(func=cmd_auth_check)

    p = sub.add_parser("programs", help="List programs (paginated)")
    p.add_argument("--handle", help="Filter by handle/name substring")
    p.add_argument("--page-size", type=int, default=DEFAULT_PAGE_SIZE)
    p.add_argument("--max-pages", type=int, default=None)
    p.add_argument("--include-policy", action="store_true", help="Include full policy text (default: sha256+length only)")
    p.set_defaults(func=cmd_programs)

    p = sub.add_parser("program", help="Get one program by handle")
    p.add_argument("handle")
    p.add_argument("--include-policy", action="store_true")
    p.set_defaults(func=cmd_program)

    p = sub.add_parser("structured-scopes", help="List all structured scopes (all pages, 50 req/min bucket)")
    p.add_argument("handle")
    p.add_argument("--page-size", type=int, default=DEFAULT_PAGE_SIZE)
    p.add_argument("--max-pages", type=int, default=None)
    p.set_defaults(func=cmd_structured_scopes)

    p = sub.add_parser("scope-exclusions", help="List scope exclusions (report categories)")
    p.add_argument("handle")
    p.set_defaults(func=cmd_scope_exclusions)

    p = sub.add_parser("weaknesses", help="List program weaknesses (paginated)")
    p.add_argument("handle")
    p.add_argument("--page-size", type=int, default=DEFAULT_PAGE_SIZE)
    p.add_argument("--max-pages", type=int, default=None)
    p.set_defaults(func=cmd_weaknesses)

    p = sub.add_parser("fetch-program", help="Fetch everything and write the normalized scope workspace (fail-closed)")
    p.add_argument("handle")
    p.add_argument("--program-dir", required=True, help="Program workspace directory")
    p.add_argument("--no-cache", action="store_true", help="Bypass the on-disk GET cache")
    p.add_argument("--cache-ttl", type=float, default=3600, help="GET cache TTL seconds (default 3600)")
    p.set_defaults(func=cmd_fetch_program)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        parser.print_help()
        return EXIT_CONFIG
    try:
        return int(func(args))
    except HackerOneNotFoundError as exc:
        print(f"NOT_FOUND: {exc}", file=sys.stderr)
        return EXIT_NOT_FOUND
    except (HackerOneAuthError, HackerOneRateLimitError) as exc:
        print(f"AUTH_OR_RATE_LIMIT: {exc}", file=sys.stderr)
        return EXIT_AUTH_OR_RATE
    except HackerOneConfigError as exc:
        print(f"CONFIG: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    except HackerOneUnavailableError as exc:
        print(f"UNAVAILABLE: {exc}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    except HackerOneError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return EXIT_UNAVAILABLE
    except BrokenPipeError:
        return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
