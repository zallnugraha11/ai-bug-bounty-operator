#!/usr/bin/env python3
"""CVSS v3.1 base score calculator (offline, deterministic).

Supports base metrics only. Example:
  cvss.py 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
  -> 9.8 CRITICAL
"""

from __future__ import annotations

import argparse
import json
import math
import sys

METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U", "C"},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
REQUIRED = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]


def roundup(value: float) -> float:
    """CVSS round-up to one decimal, avoiding binary floating point drift."""
    return math.ceil((value - 1e-10) * 10.0) / 10.0


def severity(score: float) -> str:
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def parse_vector(vector: str) -> dict[str, str]:
    vector = vector.strip()
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("vector must start with CVSS:3.1/")
    parts = vector.split("/")[1:]
    values: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise ValueError(f"invalid metric component: {part}")
        key, value = part.split(":", 1)
        if key not in METRICS:
            raise ValueError(f"unsupported metric: {key}")
        if key in values:
            raise ValueError(f"duplicate metric: {key}")
        if key in ("S",):
            if value not in METRICS[key]:
                raise ValueError(f"invalid {key} value: {value}")
        elif value not in METRICS[key]:
            raise ValueError(f"invalid {key} value: {value}")
        values[key] = value
    missing = [key for key in REQUIRED if key not in values]
    if missing:
        raise ValueError("missing metrics: " + ", ".join(missing))
    return values


def calculate(vector: str) -> dict:
    values = parse_vector(vector)
    scope_changed = values["S"] == "C"

    av = METRICS["AV"][values["AV"]]
    ac = METRICS["AC"][values["AC"]]
    ui = METRICS["UI"][values["UI"]]
    pr = METRICS["PR"][values["PR"]]
    if scope_changed and values["PR"] == "L":
        pr = 0.68
    elif scope_changed and values["PR"] == "H":
        pr = 0.50

    conf = METRICS["C"][values["C"]]
    integ = METRICS["I"][values["I"]]
    avail = METRICS["A"][values["A"]]

    iss = 1.0 - ((1.0 - conf) * (1.0 - integ) * (1.0 - avail))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        score = 0.0
    elif scope_changed:
        score = roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        score = roundup(min(impact + exploitability, 10.0))

    return {
        "vector": "CVSS:3.1/" + "/".join(f"{key}:{values[key]}" for key in REQUIRED),
        "base_score": score,
        "severity": severity(score),
        "metrics": values,
        "impact_subscore": round(impact, 4),
        "exploitability_subscore": round(exploitability, 4),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="CVSS v3.1 base score calculator")
    parser.add_argument("vector", help="CVSS:3.1/AV:.../AC:.../PR:.../UI:.../S:.../C:.../I:.../A:...")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    args = parser.parse_args()

    try:
        result = calculate(args.vector)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"SCORE: {result['base_score']:.1f}")
        print(f"SEVERITY: {result['severity']}")
        print(f"VECTOR: {result['vector']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
