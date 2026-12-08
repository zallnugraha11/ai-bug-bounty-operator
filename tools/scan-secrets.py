#!/usr/bin/env python3
"""Secret scanner for staging and pre-push checks.

Scans the files git would actually commit (or any tree), looking for credentials
that must never enter a repository. Two layers:

  1. Pattern matching for known credential shapes.
  2. Entropy heuristics for long high-entropy strings assigned to
     secret-ish names.

Exit codes: 0 clean, 1 findings, 2 cannot run.

Use `--staged` (default) before committing, `--all` before pushing, or pass
explicit paths. A deliberate example can be marked with `bbo-allow-secret` on
the same line or the line above.
"""
from __future__ import annotations

import argparse
import math
import re
import subprocess
import sys
from pathlib import Path

ALLOW_MARKER = "bbo-allow-secret"

# (name, regex, value_group) — tuned to avoid documentation prose while catching
# real shapes. `value_group` names the capture holding the candidate secret so
# placeholders ("changeme", "your_api_key_here") can be excused per value rather
# than per line: a line may legitimately mention a placeholder next to a real key.
PATTERNS: list[tuple[str, re.Pattern[str], int | None]] = [
    ("private key block",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA )?PRIVATE KEY-----"), None),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"), None),
    ("AWS secret access key",
     re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{40}"), None),
    ("GitHub token",
     re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"), None),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}"), None),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), None),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), None),
    ("Stripe key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}"), None),
    ("Twilio key", re.compile(r"\bSK[0-9a-fA-F]{32}\b"), None),
    ("SendGrid key",
     re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b"), None),
    ("OpenAI/Anthropic key",
     re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}"), None),
    ("HackerOne token",
     re.compile(r"(?i)hackerone[_-]?(?:api[_-]?)?(?:token|key)\s*[:=]\s*['\"]?"
                r"[A-Za-z0-9]{20,}"), None),
    ("bearer token",
     re.compile(r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._-]{24,}"), None),
    ("session cookie",
     re.compile(r"(?i)(?:set-)?cookie\s*:\s*[^=\n;]{0,40}"
                r"(?:session|sess|auth|jwt|token)[^=\n;]{0,20}=([^\s;]{16,})"), 1),
    ("basic auth URL",
     re.compile(r"[a-z][a-z0-9+.-]*://[^\s/:@]{1,64}:[^\s/@]{3,64}@[^\s/]"), None),
    ("generic password assignment",
     re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*['\"]([^'\"\s]{6,})['\"]"), 1),
    ("API key assignment",
     re.compile(r"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|"
                r"client[_-]?secret)\s*[:=]\s*['\"]?([A-Za-z0-9_\-/+=]{16,})['\"]?"), 1),
]

# Long token-like literals assigned to secret-ish identifiers.
ENTROPY_ASSIGN = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:token|secret|key|passwd|password|credential)[A-Za-z0-9_]*)"
    r"\s*[:=]\s*['\"]([A-Za-z0-9+/=_\-\.]{20,})['\"]"
)
ENTROPY_THRESHOLD = 3.6

SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tgz",
    ".bz2", ".xz", ".7z", ".jar", ".apk", ".dex", ".so", ".dll", ".exe", ".bin",
    ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".mp3", ".wav", ".sqlite", ".db",
}
# Files that legitimately discuss credential shapes (this scanner, its tests, the
# docs) are exempt from pattern scanning, but never from the path rules below.
DOC_EXEMPT = {
    "tools/scan-secrets.py",
    "tests/security/test_secrets.py",
    "docs/SAFETY.md",
}

# Paths that must never be committed and must never appear in a manifest either.
FORBIDDEN_PATHS = [
    re.compile(r"(^|/)\.env(\.|$)"),
    re.compile(r"(^|/)\.ssh/"),
    re.compile(r"\.pem$"),
    re.compile(r"(^|/)id_(rsa|ed25519|ecdsa|dsa)"),
    re.compile(r"(^|/)\.netrc$"),
    re.compile(r"(^|/)cookies?(\.txt|\.json)?$"),
    re.compile(r"(^|/)auth\.json$"),
    re.compile(r"(^|/)\.hackerone"),
    re.compile(r"(^|/)evidence/[^/]+/"),
    re.compile(r"(^|/)reports/[^/]+\.(md|json)$"),
    re.compile(r"(^|/)scope/(policy\.md|raw-.*\.html)$"),
]


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {c: value.count(c) for c in set(value)}
    length = len(value)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


def looks_like_placeholder(value: str) -> bool:
    low = value.lower()
    hints = ("example", "changeme", "redacted", "placeholder", "xxxx", "your_",
             "your-", "dummy", "fake", "<", ">", "todo", "sample")
    return any(h in low for h in hints)


def git_files(mode: str) -> list[Path]:
    if mode == "staged":
        cmd = ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"]
    elif mode == "all":
        cmd = ["git", "ls-files", "-z"]
    else:
        cmd = ["git", "ls-files", "-z", "--others", "--cached", "--exclude-standard"]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise SystemExit(2)
    return [Path(p) for p in result.stdout.split("\0") if p.strip()]


def scan_file(path: Path) -> list[str]:
    findings: list[str] = []
    rel = path.as_posix()

    for pattern in FORBIDDEN_PATHS:
        if pattern.search(rel):
            findings.append(f"{rel}: forbidden path (credentials, evidence or reports must not be committed)")

    if path.suffix.lower() in SKIP_SUFFIXES:
        return findings
    if not path.is_file():
        return findings

    try:
        text = path.read_text(encoding="utf-8", errors="strict")
    except (UnicodeDecodeError, OSError):
        return findings

    exempt = rel in DOC_EXEMPT
    lines = text.splitlines()
    for index, line in enumerate(lines, start=1):
        if ALLOW_MARKER in line:
            continue
        if index > 1 and ALLOW_MARKER in lines[index - 2]:
            continue
        if exempt:
            continue
        for name, pattern, value_group in PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            if value_group is not None:
                try:
                    if looks_like_placeholder(match.group(value_group)):
                        continue
                except IndexError:
                    pass
            hint = match.group(0)[:12].replace("\n", "")
            findings.append(f"{rel}:{index}: possible {name} ({hint}…)")
            break
        else:
            match = ENTROPY_ASSIGN.search(line)
            if match and not looks_like_placeholder(match.group(2)) \
                    and entropy(match.group(2)) >= ENTROPY_THRESHOLD:
                findings.append(
                    f"{rel}:{index}: high-entropy value in '{match.group(1)}' "
                    f"(entropy {entropy(match.group(2)):.2f})"
                )
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description="Scan for secrets before commit or push.")
    ap.add_argument("paths", nargs="*", help="Explicit files to scan")
    ap.add_argument("--staged", action="store_true", help="Scan staged files (default)")
    ap.add_argument("--all", action="store_true", help="Scan every tracked file")
    ap.add_argument("--untracked", action="store_true", help="Scan tracked plus untracked-not-ignored")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    if args.paths:
        files = [Path(p) for p in args.paths]
    elif args.all:
        files = git_files("all")
    elif args.untracked:
        files = git_files("untracked")
    else:
        files = git_files("staged")

    findings: list[str] = []
    for path in files:
        findings.extend(scan_file(path))

    if findings:
        print(f"FAIL  {len(findings)} secret risk(s) found:")
        for item in findings:
            print(f"      {item}")
        print("\nDo not commit until these are fixed or removed, or mark a deliberate")
        print(f"example with '{ALLOW_MARKER}' on the line.")
        return 1

    if not args.quiet:
        print(f"PASS  no secrets found in {len(files)} file(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
