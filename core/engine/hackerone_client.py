"""Read-only HackerOne Hacker API client (official, https://api.hackerone.com).

Security contract:
  * Credentials come from the environment (``H1_USERNAME`` /
    ``H1_API_TOKEN``, legacy ``HACKERONE_API_*`` as fallback) or from
    the one-time local credential store (``hackerone_credentials``:
    OS keychain / ``pass`` / a 0600 file under
    ``~/.bug-bounty-operator/`` — always OUTSIDE any repo/workspace).
    The researcher enters them once via
    ``setup-hackerone-credentials.py`` in their own terminal; agents
    never prompt for, type, or see the values. Credentials are never
    hardcoded, never included in exceptions, logs, prompts, or
    evidence, and are sent only as HTTP Basic Auth to
    ``api.hackerone.com``. ``BBO_NO_CREDENTIAL_STORE=1`` disables the
    store (env-only, ephemeral use).
  * Only GET (read) endpoints are implemented. There is deliberately no
    method for creating reports, changing report state, modifying scopes
    or programs, or managing credentials.
  * Standard library only (``urllib``) so the shared core works without
    extra packages.

Rate limits (official HackerOne documentation):
  * read operations:        600 requests/minute
  * structured scopes:       50 requests/minute
Each limit class gets its own token bucket. 429/5xx responses are retried
with exponential backoff honouring ``Retry-After``.
"""

from __future__ import annotations

import base64
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

BASE_URL = "https://api.hackerone.com"
USER_AGENT = "bug-bounty-operator/hackerone-api (+authorized-research; read-only)"

# Official limits: requests per minute per limit class.
READ_LIMIT_PER_MINUTE = 600
STRUCTURED_SCOPES_LIMIT_PER_MINUTE = 50

MAX_RETRIES = 4
DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_PAGE_SIZE = 100  # API allows 1..100, default 25; we ask for the max.

_HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,127}$")

Transport = Callable[[str, str, dict[str, str]], "tuple[int, dict[str, str], bytes]"]
# transport(method, url, headers) -> (status, response_headers, body_bytes)


class HackerOneError(RuntimeError):
    """Base error. Messages are always credential-redacted."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class HackerOneConfigError(HackerOneError):
    """Credentials missing/malformed. Raised before any request is sent."""


class HackerOneAuthError(HackerOneError):
    """HTTP 401/403 from the API (invalid or insufficient credentials)."""


class HackerOneNotFoundError(HackerOneError):
    """HTTP 404 (unknown program handle)."""


class HackerOneRateLimitError(HackerOneError):
    """HTTP 429 persisted after retries honoured Retry-After/backoff."""


class HackerOneUnavailableError(HackerOneError):
    """Network error, timeout, 5xx after retries, or invalid JSON."""


@dataclass(frozen=True)
class HackerOneCredentials:
    username: str
    token: str = field(repr=False)

    def __repr__(self) -> str:  # never leak either half through repr/str/logs
        return "HackerOneCredentials(username=<redacted>, token=<redacted>)"


def load_credentials(environ: dict[str, str] | None = None) -> HackerOneCredentials:
    """Resolve credentials: environment first, then the one-time local
    credential store (keychain/pass/0600 file). Explicit ``environ``
    dicts are honoured as-is (used by tests — env-only, no store), so
    unit tests stay hermetic. Fail closed if nothing is configured."""
    from .hackerone_credentials import default_resolve

    if environ is None:
        try:
            resolved = default_resolve()
        except ValueError as exc:  # insecure permissions on the store file
            raise HackerOneConfigError(str(exc)) from None
        username = resolved.get("H1_USERNAME", "")
        token = resolved.get("H1_API_TOKEN", "")
    else:
        username = (environ.get("H1_USERNAME") or environ.get("HACKERONE_API_USERNAME") or "").strip()
        token = (environ.get("H1_API_TOKEN") or environ.get("HACKERONE_API_TOKEN") or "").strip()
    if not username or not token:
        raise HackerOneConfigError(
            "HackerOne API credentials not configured: run once in your own terminal "
            "python3 core/scripts/setup-hackerone-credentials.py "
            "(or export H1_USERNAME and H1_API_TOKEN in the environment). No request was sent."
        )
    if ":" in username or any(c.isspace() for c in username):
        raise HackerOneConfigError("H1_USERNAME is malformed (no whitespace or ':' allowed)")
    return HackerOneCredentials(username=username, token=token)


def credentials_present(environ: dict[str, str] | None = None) -> bool:
    if environ is None:
        try:
            load_credentials()
            return True
        except HackerOneConfigError:
            return False
    return bool(
        ((environ.get("H1_USERNAME") or environ.get("HACKERONE_API_USERNAME") or "").strip())
        and ((environ.get("H1_API_TOKEN") or environ.get("HACKERONE_API_TOKEN") or "").strip())
    )


def validate_handle(handle: str) -> str:
    handle = (handle or "").strip().lower()
    if handle.startswith("https://hackerone.com/") or handle.startswith("http://hackerone.com/"):
        handle = handle.split("hackerone.com/", 1)[1].split("/")[0]
    if not _HANDLE_RE.match(handle):
        raise HackerOneConfigError(
            f"invalid program handle {handle!r}: expected e.g. 'acme' "
            "(lowercase letters, digits, '-' or '_')"
        )
    return handle


class TokenBucket:
    """Simple token bucket with an injectable clock (testable, no sleeping
    in unit tests when a fake clock + sleeper are supplied)."""

    def __init__(
        self,
        per_minute: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        if per_minute <= 0:
            raise ValueError("per-minute limit must be positive")
        self.capacity = float(per_minute)
        self.rate_per_second = float(per_minute) / 60.0
        self.tokens = float(per_minute)
        self._clock = clock
        self._sleeper = sleeper
        self._last = clock()

    def _refill(self) -> None:
        now = self._clock()
        elapsed = max(0.0, now - self._last)
        self.tokens = min(self.capacity, self.tokens + elapsed * self.rate_per_second)
        self._last = now

    def wait_time(self) -> float:
        self._refill()
        if self.tokens >= 1.0:
            return 0.0
        return (1.0 - self.tokens) / self.rate_per_second

    def acquire(self) -> None:
        wait = self.wait_time()
        if wait > 0:
            self._sleeper(wait)
            self._refill()
        self.tokens = max(0.0, self.tokens - 1.0)


def _urllib_transport(method: str, url: str, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
    request = urllib.request.Request(url, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=DEFAULT_TIMEOUT_SECONDS) as response:
            return response.status, {k.lower(): v for k, v in response.headers.items()}, response.read()
    except urllib.error.HTTPError as exc:  # API error bodies still carry JSON detail
        body = exc.read() if exc.fp is not None else b""
        headers_out = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, headers_out, body


class HackerOneClient:
    """Read-only client for the HackerOne Hacker API.

    ``transport`` is injectable for mocked tests (no network, no real
    credentials). ``credentials=None`` means credentials are loaded from
    the environment on first use; mocked tests may pass explicit dummy
    credentials that exist only in test memory.
    """

    def __init__(
        self,
        *,
        credentials: HackerOneCredentials | None = None,
        base_url: str = BASE_URL,
        transport: Transport | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        max_retries: int = MAX_RETRIES,
        cache: Any | None = None,
    ) -> None:
        self._credentials = credentials
        self.base_url = base_url.rstrip("/")
        self._transport: Transport = transport or _urllib_transport
        self._clock = clock
        self._sleeper = sleeper
        self.max_retries = max_retries
        self._cache = cache  # optional object with get(url)->dict|None / put(url, payload)
        self.read_bucket = TokenBucket(READ_LIMIT_PER_MINUTE, clock=clock, sleeper=sleeper)
        self.structured_scopes_bucket = TokenBucket(
            STRUCTURED_SCOPES_LIMIT_PER_MINUTE, clock=clock, sleeper=sleeper
        )
        self.request_count = 0

    def __repr__(self) -> str:
        return f"HackerOneClient(base_url={self.base_url!r}, requests={self.request_count})"

    # ------------------------------------------------------------- plumbing
    @property
    def credentials(self) -> HackerOneCredentials:
        if self._credentials is None:
            self._credentials = load_credentials()
        return self._credentials

    def _auth_value(self) -> str:
        creds = self.credentials
        raw = f"{creds.username}:{creds.token}".encode("utf-8")
        return base64.b64encode(raw).decode("ascii")

    def redact(self, text: str) -> str:
        """Strip the token, the Basic blob, and username:token pairs."""
        if not text:
            return text
        out = text
        try:
            creds = self.credentials
            secrets = [creds.token, creds.username, self._auth_value()]
            # Also the base64 of "username:token" pieces in case of partial logs.
            secrets.append(base64.b64encode(creds.token.encode()).decode())
        except HackerOneConfigError:
            secrets = []
        for secret in secrets:
            if secret:
                out = out.replace(secret, "<redacted>")
        out = re.sub(r"(?i)(authorization\s*:\s*basic\s+)\S+", r"\1<redacted>", out)
        out = re.sub(r"(?i)basic\s+[A-Za-z0-9+/=]{8,}", "Basic <redacted>", out)
        out = re.sub(r"(?i)(bearer\s+)\S+", r"\1<redacted>", out)
        return out

    def _headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "Authorization": f"Basic {self._auth_value()}",
            "User-Agent": USER_AGENT,
        }

    @staticmethod
    def _retry_after_seconds(headers: dict[str, str]) -> float | None:
        raw = headers.get("retry-after")
        if raw is None:
            return None
        try:
            return max(0.0, float(raw))
        except ValueError:
            return None  # HTTP-date form: fall back to exponential backoff

    def _get_json(self, url: str, *, bucket: TokenBucket) -> dict[str, Any]:
        if self._cache is not None:
            cached = self._cache.get(url)
            if cached is not None:
                return cached
        bucket.acquire()
        last_error: Exception | None = None
        for attempt in range(self.max_retries + 1):
            self.request_count += 1
            try:
                status, resp_headers, body = self._transport("GET", url, self._headers())
            except HackerOneError:
                raise
            except Exception as exc:  # urllib URLError / timeout / OSError
                last_error = exc
                if attempt < self.max_retries:
                    self._sleeper(self._backoff_seconds(attempt, None))
                    continue
                raise HackerOneUnavailableError(
                    self.redact(f"HackerOne API unreachable after {attempt + 1} attempts: {exc}")
                ) from None

            if 200 <= status < 300:
                try:
                    payload = json.loads(body.decode("utf-8"))
                except (ValueError, UnicodeDecodeError) as exc:
                    raise HackerOneUnavailableError(
                        self.redact(f"HackerOne API returned invalid JSON: {exc}")
                    ) from None
                if not isinstance(payload, dict):
                    raise HackerOneUnavailableError("HackerOne API returned a non-object JSON payload")
                if self._cache is not None:
                    self._cache.put(url, payload)
                return payload

            detail = self._error_detail(body)
            message = f"HackerOne API HTTP {status} for {self._safe_path(url)}: {detail}"
            if status in (401, 403):
                raise HackerOneAuthError(self.redact(message), status=status)
            if status == 404:
                raise HackerOneNotFoundError(self.redact(message), status=status)
            if status == 429 or status >= 500:
                if attempt < self.max_retries:
                    # Honour Retry-After, else exponential backoff; re-acquire
                    # budget token for the retry so we never burst past limits.
                    wait = self._retry_after_seconds({k.lower(): v for k, v in resp_headers.items()})
                    self._sleeper(wait if wait is not None else self._backoff_seconds(attempt, None))
                    bucket.acquire()
                    continue
                if status == 429:
                    raise HackerOneRateLimitError(self.redact(message), status=status)
                raise HackerOneUnavailableError(self.redact(message), status=status)
            raise HackerOneError(self.redact(message), status=status)

        raise HackerOneUnavailableError(  # pragma: no cover - loop always raises/returns
            self.redact(f"HackerOne API request failed: {last_error}")
        )

    @staticmethod
    def _backoff_seconds(attempt: int, retry_after: float | None) -> float:
        if retry_after is not None:
            return retry_after
        return min(30.0, 0.5 * (2 ** attempt))

    def _error_detail(self, body: bytes) -> str:
        try:
            text = body.decode("utf-8", errors="replace").strip()
        except Exception:
            return "<unreadable response body>"
        try:
            parsed = json.loads(text)
            errors = parsed.get("errors") if isinstance(parsed, dict) else None
            if isinstance(errors, list) and errors:
                parts = []
                for err in errors[:3]:
                    if isinstance(err, dict):
                        parts.append(str(err.get("detail") or err.get("title") or err.get("status") or ""))
                    else:
                        parts.append(str(err))
                detail = "; ".join(p for p in parts if p) or text
            else:
                detail = text
        except ValueError:
            detail = text
        return detail[:500]

    @staticmethod
    def _safe_path(url: str) -> str:
        parsed = urllib.parse.urlparse(url)
        return parsed.path or url

    # ------------------------------------------------------------ pagination
    def _paged(
        self,
        path: str,
        *,
        bucket: TokenBucket,
        page_size: int = DEFAULT_PAGE_SIZE,
        max_pages: int | None = None,
        extra_params: dict[str, str] | None = None,
    ) -> list[dict[str, Any]]:
        """Fetch every page. Follows ``links.next`` (same-host only),
        otherwise increments ``page[number]``. Deduplicates by (type,id)
        and stops on an empty or fully-duplicate page (loop guard)."""
        items: list[dict[str, Any]] = []
        seen: set[tuple[str, str]] = set()
        base_host = urllib.parse.urlparse(self.base_url).netloc
        params: dict[str, str] = {"page[number]": "1", "page[size]": str(page_size)}
        if extra_params:
            params.update(extra_params)
        url: str | None = f"{self.base_url}{path}?{urllib.parse.urlencode(params)}"
        page = 1
        while url is not None:
            payload = self._get_json(url, bucket=bucket)
            data = payload.get("data") or []
            if not isinstance(data, list):
                raise HackerOneUnavailableError("HackerOne API paged response 'data' is not a list")
            new_items = 0
            for item in data:
                if not isinstance(item, dict):
                    continue
                key = (str(item.get("type", "")), str(item.get("id", "")))
                if item.get("id") is not None and key in seen:
                    continue
                seen.add(key)
                items.append(item)
                new_items += 1
            if not data or new_items == 0:
                break
            if max_pages is not None and page >= max_pages:
                break
            links = payload.get("links") if isinstance(payload.get("links"), dict) else {}
            next_url = links.get("next") if links else None
            if next_url:
                parsed = urllib.parse.urlparse(str(next_url))
                if parsed.netloc and parsed.netloc != base_host:
                    # Refuse to follow a cross-host pagination link; fall
                    # back to page-number arithmetic on our own base URL.
                    next_url = None
                else:
                    # Rebuild on our base so a test-host link in docs
                    # examples can never redirect credentials elsewhere.
                    next_url = f"{self.base_url}{parsed.path}?{parsed.query}"
            if not next_url:
                if len(data) < page_size:
                    break
                page += 1
                next_params = {"page[number]": str(page), "page[size]": str(page_size)}
                if extra_params:
                    next_params.update(extra_params)
                next_url = f"{self.base_url}{path}?{urllib.parse.urlencode(next_params)}"
            else:
                page += 1
            url = next_url
        return items

    # -------------------------------------------------------------- endpoints
    def list_programs(
        self, *, page_size: int = DEFAULT_PAGE_SIZE, max_pages: int | None = None
    ) -> list[dict[str, Any]]:
        """GET /v1/hackers/programs (paginated)."""
        return self._paged("/v1/hackers/programs", bucket=self.read_bucket,
                           page_size=page_size, max_pages=max_pages)

    def get_program(self, handle: str) -> dict[str, Any]:
        """GET /v1/hackers/programs/{handle} -> the ``data`` object."""
        handle = validate_handle(handle)
        payload = self._get_json(
            f"{self.base_url}/v1/hackers/programs/{urllib.parse.quote(handle, safe='')}",
            bucket=self.read_bucket,
        )
        data = payload.get("data")
        if not isinstance(data, dict):
            raise HackerOneUnavailableError("HackerOne program response has no 'data' object")
        return data

    def list_structured_scopes(
        self,
        handle: str,
        *,
        page_size: int = DEFAULT_PAGE_SIZE,
        max_pages: int | None = None,
    ) -> list[dict[str, Any]]:
        """GET /v1/hackers/programs/{handle}/structured_scopes (all pages).

        Uses the stricter 50 req/min bucket. Beyond 10,000 scopes the API
        asks callers to switch to ``filter[id__gt]``; we surface those
        items too by continuing with an id cursor when pagination ends
        at a full final page with >=10,000 items collected.
        """
        handle = validate_handle(handle)
        path = f"/v1/hackers/programs/{urllib.parse.quote(handle, safe='')}/structured_scopes"
        items = self._paged(path, bucket=self.structured_scopes_bucket,
                            page_size=page_size, max_pages=max_pages)
        # >10k continuation via id cursor (documented API behaviour).
        guard = 0
        while len(items) >= 10_000 and guard < 100:
            guard += 1
            ids = [int(i["id"]) for i in items if str(i.get("id", "")).isdigit()]
            if not ids:
                break
            cursor = max(ids)
            more = self._paged(
                path,
                bucket=self.structured_scopes_bucket,
                page_size=page_size,
                max_pages=max_pages,
                extra_params={"filter[id__gt]": str(cursor)},
            )
            fresh = [m for m in more if int(m["id"]) > cursor] if more and str(more[0].get("id", "")).isdigit() else []
            if not fresh:
                break
            items.extend(fresh)
            if len(fresh) < page_size:
                break
        return items

    def list_scope_exclusions(self, handle: str) -> list[dict[str, Any]]:
        """GET /v1/hackers/programs/{handle}/scope_exclusions."""
        handle = validate_handle(handle)
        path = f"/v1/hackers/programs/{urllib.parse.quote(handle, safe='')}/scope_exclusions"
        return self._paged(path, bucket=self.read_bucket)

    def list_weaknesses(
        self, handle: str, *, page_size: int = DEFAULT_PAGE_SIZE, max_pages: int | None = None
    ) -> list[dict[str, Any]]:
        """GET /v1/hackers/programs/{handle}/weaknesses (paginated)."""
        handle = validate_handle(handle)
        path = f"/v1/hackers/programs/{urllib.parse.quote(handle, safe='')}/weaknesses"
        return self._paged(path, bucket=self.read_bucket, page_size=page_size, max_pages=max_pages)


class FileCache:
    """On-disk JSON cache for GET responses (workspace-local, TTL-bounded).

    Keys are SHA-256 of the URL; values never contain credentials.
    Callers must keep the cache directory out of version control
    (``**/.hackerone-cache/`` is gitignored).
    """

    def __init__(self, directory: Any, *, ttl_seconds: float = 3600.0,
                 clock: Callable[[], float] = time.time) -> None:
        from pathlib import Path

        self.directory = Path(directory)
        self.ttl_seconds = ttl_seconds
        self._clock = clock

    def _path_for(self, url: str) -> Any:
        import hashlib

        return self.directory / f"{hashlib.sha256(url.encode()).hexdigest()}.json"

    def get(self, url: str) -> dict[str, Any] | None:
        path = self._path_for(url)
        try:
            if not path.is_file():
                return None
            if self._clock() - path.stat().st_mtime > self.ttl_seconds:
                return None
            data = json.loads(path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def put(self, url: str, payload: dict[str, Any]) -> None:
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            self._path_for(url).write_text(json.dumps(payload), encoding="utf-8")
        except OSError:
            pass  # cache is an optimisation, never a correctness dependency
