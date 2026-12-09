from __future__ import annotations

import fcntl
import hashlib
import json
import subprocess
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

DEFAULT_REQUESTS_PER_SECOND = 2.0
DEFAULT_MAX_CONCURRENCY = 5
DUPLICATE_WINDOW_SECONDS = 300
STATE_VERSION = 1

EXIT_ALLOWED = 0
EXIT_DENIED = 3
EXIT_POLICY_ERROR = 4


class RatePolicyError(RuntimeError):
    pass


@dataclass(frozen=True)
class RatePolicy:
    requests_per_second: float
    max_concurrency: int
    source: str
    program_handle: str


@dataclass
class RateBudgetDecision:
    allowed: bool
    wait_seconds: float = 0.0
    reason: str = ""
    duplicate: bool = False
    rate_limit_decision: str = ""
    policy: RatePolicy | None = None
    fingerprint: str = ""

    def to_log_entry(
        self,
        *,
        program_dir: Path,
        host: str,
        agent: str,
        tool: str,
        target: str,
        request_decision: str,
        response_status: int | None = None,
    ) -> dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        return {
            "schema_version": "1.0",
            "timestamp": now,
            "program": self.policy.program_handle if self.policy else program_dir.name,
            "program_dir": str(program_dir),
            "host": host,
            "agent": agent,
            "tool": tool,
            "target": target,
            "request_decision": request_decision,
            "rate_limit_decision": self.rate_limit_decision or self.reason,
            "allowed": self.allowed,
            "wait_seconds": self.wait_seconds,
            "duplicate": self.duplicate,
            "response_status": response_status,
            "fingerprint": self.fingerprint,
            "policy": {
                "requests_per_second": self.policy.requests_per_second,
                "max_concurrency": self.policy.max_concurrency,
                "source": self.policy.source,
            }
            if self.policy
            else None,
        }


def _utc_now() -> float:
    return time.monotonic()


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def extract_host(target: str) -> str:
    raw = target.strip()
    if "://" in raw:
        host = urlparse(raw).hostname or ""
    else:
        host = raw.split("/", 1)[0]
    host = host.strip().strip("[]").lower().rstrip(".")
    if not host:
        raise ValueError(f"cannot extract host from target: {target}")
    return host


def normalize_tool_name(tool: str) -> str:
    tool = tool.strip().lower()
    if tool.startswith("mcp__"):
        tool = tool.split("__", 2)[-1]
    if tool in ("hexstrike", "hexstrike-ai", "hexstrike_mcp"):
        return "hexstrike"
    return tool or "unknown"


def request_fingerprint(*, method: str, target: str, tool: str, body: str = "") -> str:
    payload = "\n".join([method.upper().strip(), target.strip(), normalize_tool_name(tool), body.strip()])
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_rate_policy(program_dir: Path) -> RatePolicy:
    manifest = program_dir / "scope" / "program-intelligence.json"
    if not manifest.is_file():
        raise RatePolicyError(f"missing program intelligence manifest: {manifest}")
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise RatePolicyError(f"invalid JSON in {manifest}: {exc}") from exc

    program = data.get("program") or {}
    handle = str(program.get("handle") or program_dir.name)
    rate_limits = data.get("rate_limits")
    if not isinstance(rate_limits, dict):
        raise RatePolicyError("rate_limits section missing from program-intelligence.json")

    try:
        program_rps = float(rate_limits["requests_per_second"])
        program_conc = int(rate_limits["max_concurrency"])
    except (KeyError, TypeError, ValueError) as exc:
        raise RatePolicyError("rate_limits.requests_per_second/max_concurrency invalid") from exc

    if program_rps <= 0 or program_conc < 1:
        raise RatePolicyError("rate_limits values must be positive")

    source = str(rate_limits.get("source") or "policy")
    effective_rps = min(DEFAULT_REQUESTS_PER_SECOND, program_rps)
    effective_conc = min(DEFAULT_MAX_CONCURRENCY, program_conc)
    return RatePolicy(
        requests_per_second=effective_rps,
        max_concurrency=effective_conc,
        source=source,
        program_handle=handle,
    )


def scope_check(program_dir: Path, target: str) -> dict[str, Any]:
    """Fail-closed scope gate via the shared scope-check helper."""
    candidates = [
        program_dir.parent.parent / "bin" / "scope-check.py",
        Path.home() / "Documents" / "hunt" / "hackerone" / "bin" / "scope-check.py",
        Path.home() / ".bug-bounty-operator" / "core" / "scripts" / "scope-check.py",
    ]
    script = next((p for p in candidates if p.is_file()), None)
    if script is None:
        here = Path(__file__).resolve()
        script = here.parent.parent / "scripts" / "scope-check.py"
    if not script.is_file():
        return {"in_scope": False, "error": f"scope-check.py not found (looked near {script})"}

    proc = subprocess.run(
        ["python3", "-I", str(script), str(program_dir), target, "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    try:
        result = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        result = {
            "in_scope": False,
            "error": proc.stderr.strip() or "scope-check returned non-JSON output",
        }
    if proc.returncode == 2 and not result.get("error"):
        result["error"] = "scope manifest error"
    if proc.returncode == 1 and result.get("in_scope") is None:
        result["in_scope"] = False
    return result


class RateBudgetController:
    """Centralized request budget shared across agents and tools."""

    def __init__(self, program_dir: Path) -> None:
        self.program_dir = program_dir.expanduser().resolve()
        self.testing_dir = self.program_dir / "testing"
        self.state_path = self.testing_dir / "rate-budget-state.json"
        self.log_path = self.testing_dir / "rate-budget-log.jsonl"
        self.lock_path = self.testing_dir / ".rate-budget.lock"
        self.policy = load_rate_policy(self.program_dir)

    def _ensure_testing_dir(self) -> None:
        self.testing_dir.mkdir(parents=True, exist_ok=True)

    def _with_lock(self) -> Any:
        self._ensure_testing_dir()
        handle = self.lock_path.open("a+", encoding="utf-8")
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        return handle

    def _load_state(self) -> dict[str, Any]:
        if not self.state_path.is_file():
            return {"version": STATE_VERSION, "hosts": {}, "in_flight": {}, "tools": {}, "duplicates": {}}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {"version": STATE_VERSION, "hosts": {}, "in_flight": {}, "tools": {}, "duplicates": {}}
        data.setdefault("hosts", {})
        data.setdefault("in_flight", {})
        data.setdefault("tools", {})
        data.setdefault("duplicates", {})
        return data

    def _save_state(self, state: dict[str, Any]) -> None:
        self.state_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    def _prune_duplicates(self, state: dict[str, Any], now: float) -> None:
        dupes: dict[str, Any] = state.get("duplicates", {})
        expired = [fp for fp, meta in dupes.items() if now - float(meta.get("seen_at", 0)) > DUPLICATE_WINDOW_SECONDS]
        for fp in expired:
            dupes.pop(fp, None)

    def _host_bucket_wait(self, host_state: dict[str, Any], policy: RatePolicy, now: float) -> float:
        backoff_until = float(host_state.get("backoff_until", 0))
        if now < backoff_until:
            return backoff_until - now
        min_interval = 1.0 / policy.requests_per_second
        last_at = float(host_state.get("last_request_at", 0))
        elapsed = now - last_at
        if elapsed < min_interval:
            return min_interval - elapsed
        return 0.0

    def _global_in_flight(self, state: dict[str, Any]) -> int:
        now = _utc_now()
        inflight: dict[str, Any] = state.get("in_flight", {})
        stale = [key for key, meta in inflight.items() if now - float(meta.get("started_at", 0)) > 600]
        for key in stale:
            inflight.pop(key, None)
        return len(inflight)

    def acquire(
        self,
        *,
        target: str,
        agent: str,
        tool: str,
        method: str = "GET",
        body: str = "",
        allow_duplicate: bool = False,
    ) -> RateBudgetDecision:
        scope = scope_check(self.program_dir, target)
        if scope.get("error"):
            return RateBudgetDecision(
                allowed=False,
                reason=f"scope policy error: {scope['error']}",
                rate_limit_decision="deny_scope_manifest_error",
                policy=self.policy,
            )
        if not scope.get("in_scope"):
            return RateBudgetDecision(
                allowed=False,
                reason="target out of scope",
                rate_limit_decision="deny_out_of_scope",
                policy=self.policy,
            )

        host = extract_host(target)
        tool_name = normalize_tool_name(tool)
        fingerprint = request_fingerprint(method=method, target=target, tool=tool_name, body=body)

        lock = self._with_lock()
        try:
            state = self._load_state()
            now = _utc_now()
            self._prune_duplicates(state, now)

            if not allow_duplicate and fingerprint in state.get("duplicates", {}):
                return RateBudgetDecision(
                    allowed=False,
                    reason="duplicate request fingerprint within window",
                    duplicate=True,
                    rate_limit_decision="deny_duplicate",
                    policy=self.policy,
                    fingerprint=fingerprint,
                )

            hosts: dict[str, Any] = state["hosts"]
            host_state = hosts.setdefault(host, {})
            wait = self._host_bucket_wait(host_state, self.policy, now)
            inflight = self._global_in_flight(state)
            if inflight >= self.policy.max_concurrency:
                return RateBudgetDecision(
                    allowed=False,
                    wait_seconds=wait or 0.5,
                    reason="global concurrency limit reached",
                    rate_limit_decision="defer_concurrency",
                    policy=self.policy,
                    fingerprint=fingerprint,
                )
            if wait > 0:
                return RateBudgetDecision(
                    allowed=False,
                    wait_seconds=wait,
                    reason="per-host rate budget",
                    rate_limit_decision="defer_rate",
                    policy=self.policy,
                    fingerprint=fingerprint,
                )

            token = hashlib.sha256(f"{fingerprint}:{now}".encode()).hexdigest()[:16]
            state.setdefault("in_flight", {})[token] = {
                "host": host,
                "agent": agent,
                "tool": tool_name,
                "started_at": now,
                "fingerprint": fingerprint,
            }
            host_state["last_request_at"] = now
            hosts[host] = host_state
            tools: dict[str, Any] = state.setdefault("tools", {})
            tools[tool_name] = int(tools.get(tool_name, 0)) + 1
            state.setdefault("duplicates", {})[fingerprint] = {"seen_at": now, "host": host}
            self._save_state(state)
            return RateBudgetDecision(
                allowed=True,
                reason="scheduled",
                rate_limit_decision="allow",
                policy=self.policy,
                fingerprint=fingerprint,
            )
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            lock.close()

    def record_response(
        self,
        *,
        target: str,
        agent: str,
        tool: str,
        method: str,
        body: str,
        response_status: int | None,
        request_decision: str = "completed",
        error: str | None = None,
    ) -> dict[str, Any]:
        host = extract_host(target)
        tool_name = normalize_tool_name(tool)
        fingerprint = request_fingerprint(method=method, target=target, tool=tool_name, body=body)

        lock = self._with_lock()
        try:
            state = self._load_state()
            now = _utc_now()
            hosts: dict[str, Any] = state.setdefault("hosts", {})
            host_state = hosts.setdefault(host, {})
            if response_status in (429, 503) or error == "timeout":
                failures = int(host_state.get("consecutive_failures", 0)) + 1
                backoff = min(60.0, 0.5 * (2 ** (failures - 1)))
                host_state["consecutive_failures"] = failures
                host_state["backoff_until"] = now + backoff
                host_state["last_backoff_seconds"] = backoff
            elif response_status is not None and response_status < 500:
                host_state["consecutive_failures"] = 0
                host_state.pop("backoff_until", None)
            hosts[host] = host_state
            inflight: dict[str, Any] = state.setdefault("in_flight", {})
            for token, meta in list(inflight.items()):
                if meta.get("fingerprint") == fingerprint:
                    inflight.pop(token, None)
                    break
            self._save_state(state)
        finally:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
            lock.close()

        decision = RateBudgetDecision(
            allowed=True,
            reason=error or "recorded",
            rate_limit_decision="recorded",
            policy=self.policy,
            fingerprint=fingerprint,
        )
        entry = decision.to_log_entry(
            program_dir=self.program_dir,
            host=host,
            agent=agent,
            tool=tool_name,
            target=target,
            request_decision=request_decision,
            response_status=response_status,
        )
        if error:
            entry["error"] = error
        self._append_log(entry)
        return entry

    def _append_log(self, entry: dict[str, Any]) -> None:
        self._ensure_testing_dir()
        with self.log_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")

    def status(self) -> dict[str, Any]:
        state = self._load_state()
        return {
            "program": self.policy.program_handle,
            "policy": {
                "requests_per_second": self.policy.requests_per_second,
                "max_concurrency": self.policy.max_concurrency,
                "source": self.policy.source,
            },
            "in_flight": self._global_in_flight(state),
            "hosts": state.get("hosts", {}),
            "tools": state.get("tools", {}),
            "state_path": str(self.state_path),
            "log_path": str(self.log_path),
        }

