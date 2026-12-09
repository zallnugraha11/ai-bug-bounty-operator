#!/usr/bin/env python3
"""Create a workspace + validated scope manifest for a DIRECT target.

Use this when the target is NOT a HackerOne program — your own asset
or a client engagement where you hold written authorization. No
HackerOne involvement, no HackerOne credentials needed.

You must explicitly confirm authorization (this tool refuses without
it — a target declaration is an authorization claim, so be sure):

    python3 ~/.bug-bounty-operator/core/scripts/new-target.py \
        --target example.com --target '*.example.com' \
        --exclude admin.example.com \
        --i-confirm-authorized

Rule semantics (identical to HackerOne scope — nothing is widened):
    example.com          exact host only
    *.example.com        subdomains only (not the apex)
    https://app.example.com/api/*   URL prefix
    10.0.0.0/8           IP network

Creates <workspace-root>/<slug>/{scope,recon,attack-surface,testing,
evidence,findings,reports} with scope/program-intelligence.json,
scope/policy.md (declared scope), and in/out-scope.txt. Refuses to
overwrite an existing manifest. Test: the engagement still needs
Program Intelligence review of testing rules before active testing
(workspace.json starts with active_testing_allowed=false).

Exit codes: 0 ok | 2 usage/authorization-not-confirmed | 3 exists
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from _engine_bootstrap import bootstrap

    bootstrap()
except Exception:  # pragma: no cover
    pass

_script_dir = Path(__file__).resolve().parent
for _candidate in (
    _script_dir.parent,
    _script_dir,
    Path.home() / ".bug-bounty-operator" / "core",
):
    if (_candidate / "engine" / "direct_target.py").is_file():
        if str(_candidate) in sys.path:
            sys.path.remove(str(_candidate))
        sys.path.insert(0, str(_candidate))
        break

from engine.direct_target import (  # noqa: E402
    build_direct_manifest,
    derive_slug,
    validate_slug,
    write_direct_workspace,
)

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_EXISTS = 3


def _default_root() -> Path:
    override = (os.environ.get("HACKERONE_ROOT") or os.environ.get("BBO_WORKSPACE_ROOT") or "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / "Documents" / "hackerone"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Create a declared-scope workspace for a direct (non-HackerOne) target"
    )
    parser.add_argument("--slug", help="Workspace slug (default: derived from first target)")
    parser.add_argument("--target", action="append", required=True, metavar="RULE",
                        help="In-scope rule (repeatable): host, *.wildcard, URL, IP or CIDR")
    parser.add_argument("--exclude", action="append", default=[], metavar="RULE",
                        help="Out-of-scope rule (repeatable); always wins over in-scope")
    parser.add_argument("--name", help="Display name (default: slug)")
    parser.add_argument("--note", action="append", default=[], help="Researcher note for policy.md (repeatable)")
    parser.add_argument("--program-dir", type=Path, help="Explicit workspace directory (default: <root>/<slug>)")
    parser.add_argument("--i-confirm-authorized", action="store_true",
                        help="REQUIRED: declare you own this target or hold written authorization to test it")
    args = parser.parse_args(argv)

    if not args.i_confirm_authorized:
        print(
            "REFUSE: direct-target mode requires --i-confirm-authorized "
            "(declare: you own this target or hold written authorization to test it). "
            "Nothing created.",
            file=sys.stderr,
        )
        return EXIT_USAGE

    try:
        slug = validate_slug(args.slug) if args.slug else validate_slug(derive_slug(args.target[0]))
        manifest, policy_text = build_direct_manifest(
            slug=slug, targets=args.target, excludes=args.exclude,
            name=args.name, notes=args.note,
        )
    except ValueError as exc:
        print(f"REFUSE: {exc}", file=sys.stderr)
        return EXIT_USAGE

    program_dir = (
        args.program_dir.expanduser().resolve()
        if args.program_dir
        else (_default_root() / slug).resolve()
    )
    # Workspace must stay inside the chosen root/home conventions of the
    # installer: refuse control-ish paths and overwrites.
    try:
        paths = write_direct_workspace(program_dir, manifest, policy_text, slug=slug)
    except FileExistsError as exc:
        print(f"REFUSE: {exc}", file=sys.stderr)
        return EXIT_EXISTS

    print(json.dumps({
        "mode": "declared_scope",
        "slug": slug,
        "program_dir": str(program_dir),
        "targets": args.target,
        "excludes": args.exclude,
        "artifacts": {k: str(v) for k, v in sorted(paths.items())},
        "next_step": "Run Program Intelligence review (testing rules, unknowns), then the scope-check self-tests before any active testing.",
    }, indent=2, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
