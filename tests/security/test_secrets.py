#!/usr/bin/env python3
"""Tests for the secret scanner and the .gitignore policy.

Builds a throwaway git repository, plants known-bad and known-safe files, and
checks the scanner's verdict. No network access.
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

PASS = 0
FAIL = 0
REPO = Path(__file__).resolve().parents[2]
SCANNER = REPO / "tools" / "scan-secrets.py"
PY = sys.executable or "python3"


def ok(message: str) -> None:
    global PASS
    PASS += 1
    print(f"PASS  {message}")


def bad(message: str) -> None:
    global FAIL
    FAIL += 1
    print(f"FAIL  {message}")


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args],
                          capture_output=True, text=True, check=False)


def scan(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([PY, "-I", str(SCANNER), *args],
                          capture_output=True, text=True, cwd=repo, check=False)


def new_repo(tmp: Path) -> Path:
    repo = tmp / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "test")
    (repo / ".gitignore").write_text(
        (REPO / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8")
    return repo


def case(tmp: Path, name: str, filename: str, content: str, expect_clean: bool) -> None:
    repo = new_repo(tmp / f"case-{abs(hash(name))}")
    path = repo / filename
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    git(repo, "add", "-f", "--", filename)  # -f so .gitignore does not hide the case
    result = scan(repo, "--staged")
    found = result.returncode == 1
    if expect_clean and not found:
        ok(f"clean: {name}")
    elif not expect_clean and found:
        ok(f"detected: {name}")
    else:
        verb = "should have been clean" if expect_clean else "was not detected"
        bad(f"{name}: {verb}")
        print(f"      {(result.stdout or result.stderr).strip()[:300]}")


def main() -> int:
    if not SCANNER.is_file():
        print(f"FAIL  scanner not found: {SCANNER}")
        return 1

    print("== Credential shapes must be detected ==")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        cases = [
            ("AWS access key", "a.txt", "key = AKIAIOSFODNN7EXAMPLQ\n", False),
            ("GitHub PAT", "b.txt", "token: ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", False),
            ("private key header", "c.txt",
             "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n", False),
            ("Slack token", "d.txt", "url = https://hooks.slack.com/xoxb-1234567890-abcdefghij\n", False),
            ("bearer header", "e.txt",
             "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz\n", False),
            ("session cookie", "f.txt",
             "Cookie: PHPSESSID=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c\n", False),
            ("basic auth in URL", "g.txt", "endpoint=https://admin:hunter2pass@internal.example/api\n", False),
            ("generic api key", "h.txt", 'api_key = "Zx8Kq2Lm9Pn4Rt6Vw1Yb3Nc5"\n', False),
            ("org-scoped HackerOne token", "i.txt",
             "hackerone_api_token: 4f9a2b7c1e8d3a6b5c0f9e2d7a4b1c8e\n", False),
        ]
        for name, filename, content, expect_clean in cases:
            case(tmp, name, filename, content, expect_clean)

    print("\n== Documentation and placeholders must not trip the scanner ==")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        safe = [
            ("placeholder password", "s1.md", 'password = "changeme"\n', True),
            ("example token", "s2.md", 'api_key = "your_api_key_here"\n', True),
            ("prose about tokens", "s3.md",
             "Send the token in the Authorization header, never in the URL.\n", True),
            ("python os.environ read", "s4.py", 'token = os.environ["HACKERONE_TOKEN"]\n', True),
            ("allow-marked fixture", "s5.md",
             'api_key = "Zx8Kq2Lm9Pn4Rt6Vw1Yb3Nc5"  # bbo-allow-secret\n', True),
            ("cvss vector", "s6.md",
             "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n", True),
            ("sha256 in baseline", "s7.txt",
             "a3f1c9e28b7d4605ca1f9b83d27e06f4c58a9b1d3e7f2058c6a4b9d1e2f30788  core/skills/x/SKILL.md\n", True),
        ]
        for name, filename, content, expect_clean in safe:
            case(tmp, name, filename, content, expect_clean)

    print("\n== Forbidden paths are rejected even when content looks harmless ==")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        for path in (".env", "config/.env.production", "keys/id_rsa",
                     "keys/server.pem", "auth.json", "cookies.txt",
                     "program-slug/evidence/F-1/request.http",
                     "program-slug/reports/F-1-hackerone.md",
                     "program-slug/scope/policy.md"):
            case(tmp, f"forbidden path {path}", path, "harmless text\n", False)

    print("\n== .gitignore policy ==")
    with tempfile.TemporaryDirectory() as tmpdir:
        repo = new_repo(Path(tmpdir))
        must_ignore = [
            ".env", "keys/id_rsa", "cookies.json", "program/evidence/F-1/request.http",
            "program/reports/F-1-hackerone.md", "program/scope/policy.md",
            "program/recon/subdomains.txt", "__pycache__/x.pyc", "notes.bak",
            "capture.har",
        ]
        missing = []
        for path in must_ignore:
            result = git(repo, "check-ignore", "-q", "--no-index", path)
            if result.returncode != 0:
                missing.append(path)
        if missing:
            bad(f".gitignore fails to cover: {missing}")
        else:
            ok(f".gitignore covers all {len(must_ignore)} sensitive path classes")

        must_track = [
            "install.sh", "agents/recon.md", "core/bug-bounty/WORKFLOW.md",
            "core/skills/hunt-sqli/SKILL.md",
            "core/payload-library/xss/payloads.md",
            "adapters/claude-code/CLAUDE.fragment.md",
            "core/workspace-template/README.md",
        ]
        wrongly_ignored = []
        for path in must_track:
            result = git(repo, "check-ignore", "-q", "--no-index", path)
            if result.returncode == 0:
                wrongly_ignored.append(path)
        if wrongly_ignored:
            bad(f".gitignore wrongly ignores shipped files: {wrongly_ignored}")
        else:
            ok(f".gitignore keeps all {len(must_track)} shipped path classes committable")

    print("\n== The repository itself is clean ==")
    result = scan(REPO, "--all")
    if result.returncode == 0:
        ok("no secrets in this repository")
    elif result.returncode == 2:
        print("WARN  not a git repository yet; scanned tracked files only")
        ok("scanner ran")
    else:
        bad("the repository contains secret-like content")
        print(f"      {result.stdout.strip()[:600]}")

    print(f"\nRESULT  passed={PASS} failed={FAIL}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
