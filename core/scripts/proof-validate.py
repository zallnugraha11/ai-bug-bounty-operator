#!/usr/bin/env python3
"""Proof-based validation engine CLI."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from _engine_bootstrap import bootstrap

bootstrap()

from engine.proof_validation import ProofValidationEngine  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate proof-based validation lifecycle")
    parser.add_argument("program_dir", type=Path)
    parser.add_argument("finding_id", help="Finding id such as F-example-001")
    parser.add_argument("--capsule", action="store_true", help="Build redacted evidence capsule")
    parser.add_argument("--write", action="store_true", help="Write report JSON under testing/validation-reports")
    args = parser.parse_args()

    engine = ProofValidationEngine(args.program_dir.expanduser().resolve())
    report = engine.evaluate(args.finding_id, build_capsule=args.capsule)
    if args.write:
        path = engine.write_report(report)
        payload = report.to_dict()
        payload["report_path"] = str(path)
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

