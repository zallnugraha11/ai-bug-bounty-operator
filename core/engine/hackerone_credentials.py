"""One-time local HackerOne credential store.

Goal: the researcher enters credentials ONCE (via
``core/scripts/setup-hackerone-credentials.py`` in their own terminal,
never through the LLM/agent chat), and every later agent run picks
them up automatically through the shared client loader.

Storage lives OUTSIDE any repository / program workspace:

  1. OS keychain via ``secret-tool`` (GNOME Keyring / libsecret), or
  2. ``pass`` entries ``hackerone/username`` + ``hackerone/api``, or
  3. Fallback file ``~/.bug-bounty-operator/hackerone-credentials.env``
     (directory 0700, file 0600, refuses group/world-readable files).

Resolution order per field: environment > keychain > pass > file.
Set ``BBO_NO_CREDENTIAL_STORE=1`` to disable the store entirely
(ephemeral/CI use; environment variables only then). Override the
fallback file location with ``BBO_HACKERONE_CREDENTIALS_FILE``.

Values are never logged, never included in exceptions, and never
written anywhere except the single selected backend.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Callable

STATE_DIRNAME = ".bug-bounty-operator"
CREDENTIALS_FILENAME = "hackerone-credentials.env"  # bbo-allow-secret: public filename only, not a credential value
SERVICE_NAME = "bug-bounty-operator"
PASS_USERNAME_ENTRY = "hackerone/username"
PASS_TOKEN_ENTRY = "hackerone/api"
KEYCHAIN_USERNAME_ACCOUNT = "hackerone-username"
KEYCHAIN_TOKEN_ACCOUNT = "hackerone-token"

Lookup = Callable[[str], str | None]  # field -> secret value or None


def store_disabled(environ: dict[str, str] | None = None) -> bool:
    env = os.environ if environ is None else environ
    return env.get("BBO_NO_CREDENTIAL_STORE") == "1"


def credentials_file(environ: dict[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    override = (env.get("BBO_HACKERONE_CREDENTIALS_FILE") or "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / STATE_DIRNAME / CREDENTIALS_FILENAME


# --------------------------------------------------------------------- file
def parse_credentials_file(path: Path) -> dict[str, str]:
    """Parse KEY=VALUE lines. Raises ValueError on insecure permissions."""
    if not path.is_file():
        return {}
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        raise ValueError(
            f"credentials file {path} is readable by group/other (mode {mode:03o}); "
            "refusing to load it. Run setup-hackerone-credentials.py status, "
            "or fix with: chmod 600 <file>"
        )
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        key, sep, value = line.partition("=")
        if not sep:
            continue
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key in ("H1_USERNAME", "H1_API_TOKEN"):
            values[key] = value
    return values


def write_credentials_file(path: Path, *, username: str, token: str) -> Path:
    """Write the fallback credentials file with 0700 dir / 0600 file."""
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    content = (
        "# HackerOne API credentials for bug-bounty-operator (local only).\n"
        "# Created by setup-hackerone-credentials.py. Do not commit or copy\n"
        "# this file into a repository or program workspace.\n"
        f"H1_USERNAME={username}\n"
        f"H1_API_TOKEN={token}\n"
    )
    tmp = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def remove_credentials_file(path: Path) -> bool:
    try:
        path.unlink()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return False


# ------------------------------------------------------------------ keychain
def _run_secret_tool(args: list[str], *, input_data: str | None = None,
                     timeout: float = 10.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["secret-tool", *args], input=input_data,
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        return proc.returncode, proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def secret_tool_available() -> bool:
    if shutil.which("secret-tool") is None:
        return False
    code, _ = _run_secret_tool(
        ["lookup", "service", SERVICE_NAME, "account", "__bbo_probe__"]
    )
    return code == 1  # 1 = keyring reachable, item simply not found


def keychain_lookup(field: str) -> str | None:
    account = KEYCHAIN_USERNAME_ACCOUNT if field == "H1_USERNAME" else KEYCHAIN_TOKEN_ACCOUNT
    code, out = _run_secret_tool(["lookup", "service", SERVICE_NAME, "account", account])
    value = out.strip()
    return value if code == 0 and value else None


def keychain_store(*, username: str, token: str) -> bool:
    label = "bug-bounty-operator HackerOne credentials"
    for account, value in (
        (KEYCHAIN_USERNAME_ACCOUNT, username),
        (KEYCHAIN_TOKEN_ACCOUNT, token),
    ):
        code, _ = _run_secret_tool(
            ["store", "--label", label, "service", SERVICE_NAME, "account", account],
            input_data=value,
        )
        if code != 0:
            return False
    return True


def keychain_remove() -> None:
    for account in (KEYCHAIN_USERNAME_ACCOUNT, KEYCHAIN_TOKEN_ACCOUNT):
        _run_secret_tool(["clear", "service", SERVICE_NAME, "account", account])


# ----------------------------------------------------------------------- pass
def _pass_store_dir(environ: dict[str, str] | None = None) -> Path:
    env = os.environ if environ is None else environ
    override = (env.get("PASSWORD_STORE_DIR") or "").strip()
    return Path(override).expanduser() if override else Path.home() / ".password-store"


def pass_available(environ: dict[str, str] | None = None) -> bool:
    return shutil.which("pass") is not None and _pass_store_dir(environ).is_dir()


def _run_pass(args: list[str], *, input_data: str | None = None,
              timeout: float = 15.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["pass", *args], input=input_data,
            capture_output=True, text=True, timeout=timeout, check=False,
        )
        return proc.returncode, proc.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return 127, ""


def pass_lookup(field: str) -> str | None:
    entry = PASS_USERNAME_ENTRY if field == "H1_USERNAME" else PASS_TOKEN_ENTRY
    if not (_pass_store_dir() / f"{entry}.gpg").is_file():
        return None
    code, out = _run_pass(["show", entry])
    value = out.splitlines()[0].strip() if out.splitlines() else ""
    return value if code == 0 and value else None


def pass_store(*, username: str, token: str) -> bool:
    for entry, value in ((PASS_USERNAME_ENTRY, username), (PASS_TOKEN_ENTRY, token)):
        code, _ = _run_pass(["insert", "-m", "-f", entry], input_data=value + "\n")
        if code != 0:
            return False
    return True


def pass_remove() -> None:
    for entry in (PASS_USERNAME_ENTRY, PASS_TOKEN_ENTRY):
        if (_pass_store_dir() / f"{entry}.gpg").is_file():
            _run_pass(["rm", "-f", entry])


# ------------------------------------------------------------------ resolution
def resolve_field(
    field: str,
    environ: dict[str, str],
    *,
    file_path: Path | None = None,
    keychain: Lookup | None = None,
    pass_lookup_fn: Lookup | None = None,
    use_store: bool = True,
) -> str:
    """Resolve one credential field through env > keychain > pass > file."""
    value = (environ.get(field) or "").strip()
    if value:
        return value
    legacy = (
        "HACKERONE_API_USERNAME" if field == "H1_USERNAME" else "HACKERONE_API_TOKEN"
    )
    value = (environ.get(legacy) or "").strip()
    if value or not use_store:
        return value
    if keychain is not None:
        found = keychain(field)
        if found:
            return found
    if pass_lookup_fn is not None:
        found = pass_lookup_fn(field)
        if found:
            return found
    if file_path is not None:
        stored = parse_credentials_file(file_path)  # may raise ValueError (permissions)
        return stored.get(field, "")
    return value


def configured_sources(
    environ: dict[str, str] | None = None,
    *,
    file_path: Path | None = None,
) -> dict[str, bool]:
    """Presence-only status (never values) for setup/doctor reporting."""
    env = os.environ if environ is None else environ
    path = file_path or credentials_file(env)
    sources = {
        "environment": bool(
            (env.get("H1_USERNAME") or env.get("HACKERONE_API_USERNAME") or "").strip()
            and (env.get("H1_API_TOKEN") or env.get("HACKERONE_API_TOKEN") or "").strip()
        ),
        "keychain": False,
        "pass": False,
        "file": False,
    }
    if store_disabled(env):
        return sources
    if secret_tool_available() and keychain_lookup("H1_API_TOKEN"):
        sources["keychain"] = True
    if pass_available(env) and pass_lookup("H1_API_TOKEN"):
        sources["pass"] = True
    if path.is_file():
        sources["file"] = bool(parse_credentials_file(path).get("H1_API_TOKEN"))
    return sources


def remove_all_backends(*, file_path: Path | None = None, keep: str | None = None) -> None:
    """Remove stored credentials from every backend except ``keep``
    ('keychain' | 'pass' | 'file'), so one setup run leaves a single
    source of truth and stale backends cannot shadow fresh values."""
    if keep != "keychain" and shutil.which("secret-tool"):
        keychain_remove()
    if keep != "pass" and pass_available():
        pass_remove()
    if keep != "file":
        remove_credentials_file(file_path or credentials_file())


def default_resolve(environ: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ if environ is None else environ
    if store_disabled(env):
        return {
            "H1_USERNAME": resolve_field("H1_USERNAME", env, use_store=False),
            "H1_API_TOKEN": resolve_field("H1_API_TOKEN", env, use_store=False),
        }
    file_path = credentials_file(env)
    keychain_fn = keychain_lookup if shutil.which("secret-tool") else None
    pass_fn = pass_lookup if pass_available(env) else None
    return {
        "H1_USERNAME": resolve_field(
            "H1_USERNAME", env, file_path=file_path,
            keychain=keychain_fn, pass_lookup_fn=pass_fn,
        ),
        "H1_API_TOKEN": resolve_field(
            "H1_API_TOKEN", env, file_path=file_path,
            keychain=keychain_fn, pass_lookup_fn=pass_fn,
        ),
    }
