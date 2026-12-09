#!/usr/bin/env python3
"""Adaptive hypothesis engine CLI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _engine_bootstrap import bootstrap

bootstrap()

from engine.hypothesis_engine import AdaptiveHypothesisEngine  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Adaptive hypothesis workflow engine")
    parser.add_argument("program_dir", type=Path)
    sub = parser.add_subparsers(dest="command", required=True)

    observe = sub.add_parser("observe")
    observe.add_argument("--note", required=True)
    observe.add_argument("--source", required=True)
    observe.add_argument("--asset", default="")

    model = sub.add_parser("model")
    model.add_argument("--technologies", required=True, help="Comma-separated technologies")
    model.add_argument("--architecture", required=True)
    model.add_argument("--notes", default="")

    hypothesize = sub.add_parser("hypothesize")
    hypothesize.add_argument("--title", required=True)
    hypothesize.add_argument("--vuln-class", required=True)
    hypothesize.add_argument("--target", required=True)
    hypothesize.add_argument("--rationale", required=True)
    hypothesize.add_argument("--techniques", default="", help="Comma-separated techniques")

    sub.add_parser("prioritize")
    sub.add_parser("list")

    next_cmd = sub.add_parser("next", help="Return highest-priority open hypotheses")
    next_cmd.add_argument("--limit", type=int, default=1)

    techniques_cmd = sub.add_parser("techniques", help="Suggest techniques for a hypothesis")
    techniques_cmd.add_argument("hypothesis_id")

    prune = sub.add_parser("prune")
    prune.add_argument("--min-score", type=int, default=5)

    record_test = sub.add_parser("record-test")
    record_test.add_argument("hypothesis_id")
    record_test.add_argument("--outcome", required=True)
    record_test.add_argument("--evidence", required=True)
    record_test.add_argument("--technique", default="")

    analyze = sub.add_parser("analyze")
    analyze.add_argument("hypothesis_id")
    analyze.add_argument("--summary", required=True)
    analyze.add_argument("--supports", choices=("true", "false"), required=True)

    update = sub.add_parser("update")
    update.add_argument("hypothesis_id")
    update.add_argument("--status", required=True)
    update.add_argument("--note", default="")

    args = parser.parse_args()
    engine = AdaptiveHypothesisEngine(args.program_dir.expanduser().resolve())

    if args.command == "observe":
        out = engine.observe(note=args.note, source=args.source, asset=args.asset)
    elif args.command == "model":
        techs = [t.strip() for t in args.technologies.split(",") if t.strip()]
        out = engine.model(technologies=techs, architecture=args.architecture, notes=args.notes)
    elif args.command == "hypothesize":
        techniques = [t.strip() for t in args.techniques.split(",") if t.strip()]
        out = engine.hypothesize(
            title=args.title,
            vuln_class=args.vuln_class,
            target=args.target,
            rationale=args.rationale,
            techniques=techniques,
        ).to_dict()
    elif args.command == "prioritize":
        out = engine.prioritize()
    elif args.command == "list":
        out = engine.list_hypotheses()
    elif args.command == "next":
        out = engine.next_action(limit=args.limit)
    elif args.command == "techniques":
        matches = [h for h in engine.list_hypotheses() if h.get("id") == args.hypothesis_id]
        if not matches:
            raise SystemExit(f"hypothesis not found: {args.hypothesis_id}")
        out = {"id": args.hypothesis_id, "techniques": engine.select_techniques(matches[0])}
    elif args.command == "prune":
        out = engine.prune(min_score=args.min_score)
    elif args.command == "record-test":
        out = engine.record_test(
            args.hypothesis_id,
            outcome=args.outcome,
            evidence=args.evidence,
            technique=args.technique,
        )
    elif args.command == "analyze":
        out = engine.analyze(
            args.hypothesis_id,
            summary=args.summary,
            supports=args.supports == "true",
        )
    elif args.command == "update":
        out = engine.update(args.hypothesis_id, status=args.status, note=args.note)
    else:
        return 2

    print(json.dumps(out, indent=2, sort_keys=True, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())

