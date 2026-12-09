#!/usr/bin/env python3
"""Centralized rate-budget gate for all active requests.

Every agent and tool must acquire budget before sending an in-scope request,
then record the response for backoff and centralized accounting.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _engine_bootstrap import bootstrap

bootstrap()

from engine.rate_budget import (  # noqa: E402
    EXIT_ALLOWED,
    EXIT_DENIED,
    EXIT_POLICY_ERROR,
    RateBudgetController,
    RatePolicyError,
    extract_host,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Shared rate-budget controller")
    parser.add_argument("program_dir", type=Path, help="Program workspace directory")
    sub = parser.add_subparsers(dest="command", required=True)

    acquire = sub.add_parser("acquire", help="Acquire budget before a request")
    acquire.add_argument("target", help="Host or URL")
    acquire.add_argument("--agent", required=True, help="Agent id launching the request")
    acquire.add_argument("--tool", required=True, help="Tool name (curl, httpx, hexstrike, ...)")
    acquire.add_argument("--method", default="GET")
    acquire.add_argument("--body", default="")
    acquire.add_argument("--allow-duplicate", action="store_true")

    record = sub.add_parser("record", help="Record response/backoff after a request")
    record.add_argument("target")
    record.add_argument("--agent", required=True)
    record.add_argument("--tool", required=True)
    record.add_argument("--method", default="GET")
    record.add_argument("--body", default="")
    record.add_argument("--status", type=int, default=None)
    record.add_argument("--error", default=None)

    sub.add_parser("status", help="Show current controller state")

    args = parser.parse_args()
    program_dir = args.program_dir.expanduser().resolve()
    try:
        controller = RateBudgetController(program_dir)
    except RatePolicyError as exc:
        print(json.dumps({"allowed": False, "error": str(exc)}, indent=2))
        return EXIT_POLICY_ERROR

    if args.command == "status":
        print(json.dumps(controller.status(), indent=2, sort_keys=True))
        return EXIT_ALLOWED

    if args.command == "acquire":
        decision = controller.acquire(
            target=args.target,
            agent=args.agent,
            tool=args.tool,
            method=args.method,
            body=args.body,
            allow_duplicate=args.allow_duplicate,
        )
        entry = decision.to_log_entry(
            program_dir=program_dir,
            host=extract_host(args.target),
            agent=args.agent,
            tool=args.tool,
            target=args.target,
            request_decision="acquire",
        )
        controller._append_log(entry)  # noqa: SLF001 - intentional audit trail
        print(json.dumps({**entry, "allowed": decision.allowed, "wait_seconds": decision.wait_seconds}, indent=2))
        return EXIT_ALLOWED if decision.allowed else EXIT_DENIED

    if args.command == "record":
        entry = controller.record_response(
            target=args.target,
            agent=args.agent,
            tool=args.tool,
            method=args.method,
            body=args.body,
            response_status=args.status,
            error=args.error,
        )
        print(json.dumps(entry, indent=2, sort_keys=True))
        return EXIT_ALLOWED

    return 2


if __name__ == "__main__":
    sys.exit(main())

