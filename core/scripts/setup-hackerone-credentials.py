#!/usr/bin/env python3
"""One-time HackerOne API credential setup (run by the RESEARCHER).

Run this yourself, once, in your own terminal:

    python3 core/scripts/setup-hackerone-credentials.py

(from an installed core: ``python3 ~/.bug-bounty-operator/core/scripts/
setup-hackerone-credentials.py``). You will be prompted for your
HackerOne username and API token (token input is hidden). The values
are stored in exactly one local backend OUTSIDE the repo/workspace:

  1. OS keychain (``secret-tool`` / GNOME Keyring) when available, else
  2. ``pass`` (entries ``hackerone/username`` + ``hackerone/api``) when
     a password store is initialized, else
  3. ``~/.bug-bounty-operator/hackerone-credentials.env`` (dir 0700,
     file 0600).

After that, every agent run finds the credentials automatically via
the shared loader (env vars still win when set). Re-running setup
replaces the stored values. NEVER type your token into an agent chat
or prompt — agents must instruct you to run this script instead.

Subcommands:
    setup            Interactive one-time entry (default when no args)
    status           Show which source is configured (never values)
    remove           Delete stored credentials from all backends

Forcing a backend (testing / preference): --backend keychain|pass|file
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    from _engine_bootstrap import bootstrap

    bootstrap()
except Exception:  # pragma: no cover - best-effort path fix
    pass

_script_dir = Path(__file__).resolve().parent
for _candidate in (
    _script_dir.parent,
    _script_dir,
    Path.home() / ".bug-bounty-operator" / "core",
):
    if (_candidate / "engine" / "hackerone_credentials.py").is_file():
        if str(_candidate) in sys.path:
            sys.path.remove(str(_candidate))
        sys.path.insert(0, str(_candidate))
        break

from engine.hackerone_credentials import (  # noqa: E402
    configured_sources,
    credentials_file,
    keychain_store,
    pass_available,
    pass_store,
    remove_all_backends,
    secret_tool_available,
    write_credentials_file,
)


def _choose_backend(requested: str | None) -> str:
    if requested:
        return requested
    if secret_tool_available():
        return "keychain"
    if pass_available():
        return "pass"
    return "file"


def _store(backend: str, *, username: str, token: str) -> Path | None:
    """Store in the chosen backend; returns a display location."""
    if backend == "keychain":
        if keychain_store(username=username, token=token):
            return None  # location label handled by caller
        raise RuntimeError("secret-tool store failed (is a keyring running?)")
    if backend == "pass":
        if pass_store(username=username, token=token):
            return None
        raise RuntimeError("pass insert failed (is the password store initialized?)")
    return write_credentials_file(credentials_file(), username=username, token=token)


def _location_label(backend: str, path: Path | None) -> str:
    if backend == "keychain":
        return "OS keychain (secret-tool)"
    if backend == "pass":
        return "pass (hackerone/username, hackerone/api)"
    return str(path or credentials_file())


def cmd_setup(args: argparse.Namespace) -> int:
    print("HackerOne API credentials — one-time local setup")
    print("Stored outside the repo/workspace; agents will find them automatically.")
    print("Leave blank to abort. Token input is hidden and never sent to any agent.\n")
    try:
        username = input("H1 username: ").strip()
        token = getpass.getpass("H1 API token (hidden): ").strip()
        confirm = getpass.getpass("Repeat token: ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\nAborted; nothing stored.")
        return 2
    if not username or not token:
        print("Aborted: username and token are both required; nothing stored.")
        return 2
    if ":" in username or any(c.isspace() for c in username):
        print("Aborted: username must not contain whitespace or ':'; nothing stored.")
        return 2
    if token != confirm:
        print("Aborted: tokens do not match; nothing stored.")
        return 2

    backend = _choose_backend(args.backend)
    try:
        path = _store(backend, username=username, token=token)
    except RuntimeError as exc:
        print(f"FAILED to store credentials: {exc}")
        if args.backend is None and backend != "file":
            print("Falling back to the 0600 file backend...")
            try:
                path = write_credentials_file(credentials_file(), username=username, token=token)
                backend = "file"
            except OSError as file_exc:
                print(f"FAILED file backend too: {file_exc}")
                return 1
        else:
            return 1
    # Single source of truth: clear stale copies in other backends.
    remove_all_backends(keep=backend)
    print(f"Saved to: {_location_label(backend, path)}")
    print("Verify anytime with: setup-hackerone-credentials.py status")
    print("Note: environment variables H1_USERNAME/H1_API_TOKEN, when set, override the store.")
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    sources = configured_sources()
    any_set = any(sources.values())
    for name, present in sources.items():
        print(f"{name}: {'configured' if present else 'not set'}")
    if sources["file"]:
        path = credentials_file()
        mode = path.stat().st_mode & 0o777 if path.is_file() else None
        print(f"file path: {path} (mode {mode:03o})" if mode is not None else f"file path: {path}")
        if mode is not None and mode & 0o077:
            print("WARNING: credentials file is group/world-readable; fix with chmod 600")
    if not any_set:
        print("\nNot configured yet. Run: setup-hackerone-credentials.py")
        return 1
    print("\nConfigured. Agents will load credentials automatically (env vars win when set).")
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    remove_all_backends(keep=None)
    print("Removed stored HackerOne credentials from keychain/pass/file backends.")
    print("Environment variables (if exported in this shell) are unaffected; use `unset` for those.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="One-time local HackerOne credential setup (researcher-run, never via agent chat)"
    )
    sub = parser.add_subparsers(dest="command")
    p = sub.add_parser("setup", help="Interactive one-time credential entry (default)")
    p.add_argument("--backend", choices=("keychain", "pass", "file"), default=None,
                   help="Force storage backend (default: auto-detect)")
    p.set_defaults(func=cmd_setup)
    p = sub.add_parser("status", help="Show configured source(s) without printing secrets")
    p.set_defaults(func=cmd_status)
    p = sub.add_parser("remove", help="Delete stored credentials from all backends")
    p.set_defaults(func=cmd_remove)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:  # no subcommand -> interactive setup
        return cmd_setup(argparse.Namespace(backend=None))
    return int(func(args))


if __name__ == "__main__":
    sys.exit(main())
