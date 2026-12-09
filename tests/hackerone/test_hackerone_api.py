#!/usr/bin/env python3
"""Official HackerOne API integration tests (fully mocked, no network,
no real credentials).

Covers: valid/invalid auth, program not found, pagination, structured
scope parsing, scope exclusions parsing, eligibility handling,
rate-limit handling (429 + Retry-After + bucket limits), token
redaction, scope-enforcement integration, API unavailable / stale data.

Exit 0 when every case passes.
"""
from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "core"))

from engine.hackerone_client import (  # noqa: E402
    STRUCTURED_SCOPES_LIMIT_PER_MINUTE,
    HackerOneAuthError,
    HackerOneClient,
    HackerOneConfigError,
    HackerOneCredentials,
    HackerOneNotFoundError,
    HackerOneRateLimitError,
    HackerOneUnavailableError,
    TokenBucket,
    load_credentials,
)
from engine.hackerone_models import (  # noqa: E402
    normalize_asset_type,
    parse_assets,
    parse_exclusion,
    parse_program,
    parse_weakness,
    partition_assets,
)
from engine.program_intelligence import (  # noqa: E402
    build_manifest,
    fetch_program_snapshot,
    snapshot_is_stale,
    write_workspace,
)

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PY = sys.executable or "python3"

PASS = 0
FAIL = 0


def ok(message: str) -> None:
    global PASS
    PASS += 1
    print(f"PASS  {message}")


def bad(message: str, detail: str = "") -> None:
    global FAIL
    FAIL += 1
    print(f"FAIL  {message}" + (f" -- {detail}" if detail else ""))


def check(condition: bool, message: str, detail: str = "") -> None:
    ok(message) if condition else bad(message, detail)


DUMMY = HackerOneCredentials(username="researcher1", token="dummy-token-do-not-print")


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def fixture_transport(fixtures: Path = FIXTURES, *, fail_first: list[tuple[int, dict, bytes]] | None = None,
                      record: list[dict] | None = None):
    """Transport serving fixture JSON by endpoint+page, like the real API."""
    pending = list(fail_first or [])

    def transport(method: str, url: str, headers: dict[str, str]):
        if record is not None:
            record.append({"method": method, "url": url, "headers": dict(headers)})
        if pending:
            return pending.pop(0)
        parsed = urlparse(url)
        path = parsed.path
        page = parse_qs(parsed.query).get("page[number]", ["1"])[0]
        name = None
        if path.endswith("/structured_scopes"):
            name = f"structured_scopes-page{page}.json"
        elif path.endswith("/scope_exclusions"):
            name = "scope_exclusions.json"
        elif path.endswith("/weaknesses"):
            name = "weaknesses.json"
        elif path == "/v1/hackers/programs":
            name = f"programs-page{page}.json"
        elif path.startswith("/v1/hackers/programs/"):
            name = f"program-{path.rsplit('/', 1)[-1]}.json"
        fixture = fixtures / name if name else None
        if fixture is None or not fixture.is_file():
            return 404, {"content-type": "application/json"}, b'{"errors":[{"detail":"not found"}]}'
        return 200, {"content-type": "application/json"}, fixture.read_bytes()

    return transport


def make_client(transport, clock: FakeClock | None = None) -> HackerOneClient:
    clock = clock or FakeClock()
    return HackerOneClient(
        credentials=DUMMY, transport=transport, clock=clock, sleeper=clock.sleep,
    )


def load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


# --------------------------------------------------------------------- cases
def test_auth_header_and_repr() -> None:
    record: list[dict] = []
    client = make_client(fixture_transport(record=record))
    client.get_program("acme")
    expected = "Basic " + base64.b64encode(b"researcher1:dummy-token-do-not-print").decode()
    check(record and record[0]["headers"].get("Authorization") == expected,
          "valid auth: HTTP Basic header built from env-style credentials")
    check("dummy-token-do-not-print" not in repr(client) and "dummy-token-do-not-print" not in repr(DUMMY),
          "credentials never appear in repr")
    check((DUMMY.username in repr(client)) is False, "username never appears in repr")


def test_missing_and_invalid_auth() -> None:
    try:
        load_credentials({})
        bad("missing credentials must fail closed before any request")
    except HackerOneConfigError as exc:
        check("dummy" not in str(exc) and "H1_API_TOKEN" in str(exc),
              "missing credentials: fail-closed config error naming the env vars")

    creds = load_credentials({"H1_USERNAME": "u1", "H1_API_TOKEN": "t1-secret"})
    check(creds.username == "u1", "H1_USERNAME/H1_API_TOKEN are read from the environment")
    legacy = load_credentials({"HACKERONE_API_USERNAME": "u2", "HACKERONE_API_TOKEN": "t2"})
    check(legacy.username == "u2", "legacy HACKERONE_API_* env aliases still work")

    def unauthorized(method, url, headers):
        return 401, {}, b'{"errors":[{"detail":"invalid credentials dummy-token-do-not-print"}]}'

    client = make_client(unauthorized)
    try:
        client.list_programs()
        bad("HTTP 401 must raise HackerOneAuthError")
    except HackerOneAuthError as exc:
        check("dummy-token-do-not-print" not in str(exc),
              "invalid auth: token redacted from error message", str(exc))
        check(exc.status == 401, "invalid auth: status preserved (401)")


def test_program_not_found() -> None:
    client = make_client(fixture_transport())
    try:
        client.get_program("does-not-exist")
        bad("unknown handle must raise HackerOneNotFoundError")
    except HackerOneNotFoundError as exc:
        check(exc.status == 404, "program not found: HTTP 404 mapped to NotFoundError")


def test_pagination() -> None:
    client = make_client(fixture_transport())
    programs = client.list_programs(page_size=2)
    handles = [parse_program(p).handle for p in programs]
    check(handles == ["acme", "globex", "initech"],
          "pagination: programs walk links.next across pages", str(handles))

    scopes = client.list_structured_scopes("acme", page_size=5)
    ids = [a["id"] for a in scopes]
    check(ids == ["101", "102", "103", "104", "105", "106", "107"],
          "pagination: structured scopes walk all pages without duplicates", str(ids))


def test_structured_scope_parsing_and_types() -> None:
    client = make_client(fixture_transport())
    assets = parse_assets(client.list_structured_scopes("acme", page_size=5))
    by_id = {a.structured_scope_id: a for a in assets}
    check(by_id["101"].type == "url" and by_id["101"].value == "https://api.example.com",
          "scope parse: URL asset keeps URL rule text")
    check(by_id["102"].type == "wildcard" and by_id["102"].value == "*.example.com",
          "scope parse: WILDCARD stays a wildcard (never widened/narrowed)")
    check(by_id["103"].type == "domain" and by_id["103"].value == "example.com",
          "scope parse: DOMAIN stays an exact host (apex != wildcard)")
    check(by_id["106"].type == "ip" and by_id["106"].value == "203.0.113.10",
          "scope parse: IP asset normalized as ip")
    check(normalize_asset_type("SOMETHING_NEW") == "other",
          "scope parse: unknown asset_type falls back to 'other' (raw preserved, never guessed)")
    check(by_id["101"].max_severity == "critical" and by_id["101"].instruction == "This is our API",
          "scope parse: max_severity + instruction preserved")
    check(by_id["101"].eligible_for_bounty is True and by_id["101"].eligible_for_submission is True,
          "scope parse: eligibility flags preserved")


def test_eligibility_partition() -> None:
    client = make_client(fixture_transport())
    assets = parse_assets(client.list_structured_scopes("acme", page_size=5))
    in_scope, out_scope = partition_assets(assets)
    in_ids = sorted(a.structured_scope_id for a in in_scope)
    out_ids = sorted(a.structured_scope_id for a in out_scope)
    check(in_ids == ["101", "102", "103", "104", "106"],
          "eligibility: only eligible_for_submission=true is in scope", str(in_ids))
    check(out_ids == ["105", "107"],
          "eligibility: submission=false AND missing-flag assets fail closed to out-of-scope", str(out_ids))
    legacy = next(a for a in in_scope if a.structured_scope_id == "104")
    check(legacy.eligible_for_bounty is False and legacy.to_manifest_asset()["bounty_eligible"] is False,
          "eligibility: bounty-ineligible asset flagged, never promotable as bounty target")
    check("NOT a bounty target" in legacy.to_manifest_asset()["notes"],
          "eligibility: manifest notes warn against bounty promotion")


def test_scope_exclusions_parsing() -> None:
    client = make_client(fixture_transport())
    exclusions = [parse_exclusion(i) for i in client.list_scope_exclusions("acme")]
    check(len(exclusions) == 2 and exclusions[0].category == "Missing security headers",
          "scope exclusions: category/details parsed verbatim")
    # Exclusions are report categories, NOT host rules: they must not land in out_of_scope rules.
    snapshot = fetch_program_snapshot(make_client(fixture_transport()), "acme")
    manifest = build_manifest(snapshot)
    out_values = [a["value"] for a in manifest["scope"]["out_of_scope"]]
    check(all("Missing security headers" not in v for v in out_values),
          "scope exclusions: categories never converted into out-of-scope host rules")
    check(any("Missing security headers" in n for n in manifest["testing_rules"]["notes"]),
          "scope exclusions: surfaced in testing_rules notes for every agent")
    check(manifest["hackerone"]["counts"]["scope_exclusions"] == 2,
          "scope exclusions: counted in the hackerone snapshot block")


def test_weaknesses_parsing() -> None:
    client = make_client(fixture_transport())
    weaknesses = [parse_weakness(i) for i in client.list_weaknesses("acme")]
    check([w.external_id for w in weaknesses] == ["cwe-352", "cwe-89"],
          "weaknesses: parsed with external ids preserved")


def test_rate_limit_retry_and_buckets() -> None:
    clock = FakeClock()
    transport = fixture_transport(fail_first=[
        (429, {"retry-after": "2"}, b'{"errors":[{"detail":"slow down"}]}'),
    ])
    client = make_client(transport, clock)
    program = parse_program(client.get_program("acme"))
    check(program.handle == "acme", "rate limit: 429 with Retry-After is retried and succeeds")
    check(clock.sleeps and clock.sleeps[0] == 2.0,
          "rate limit: Retry-After honoured before retry", str(clock.sleeps))

    # Persistent 429 -> HackerOneRateLimitError (token still redacted).
    def always_429(method, url, headers):
        return 429, {"retry-after": "0"}, b'{"errors":[{"detail":"slow down dummy-token-do-not-print"}]}'

    client2 = make_client(always_429, FakeClock())
    try:
        client2.list_programs()
        bad("persistent 429 must raise HackerOneRateLimitError")
    except HackerOneRateLimitError as exc:
        check("dummy-token-do-not-print" not in str(exc),
              "rate limit: token redacted from persistent-429 error")

    # Bucket arithmetic: structured-scopes bucket is the strict 50/min.
    bucket_clock = FakeClock()
    bucket = TokenBucket(STRUCTURED_SCOPES_LIMIT_PER_MINUTE, clock=bucket_clock, sleeper=bucket_clock.sleep)
    for _ in range(STRUCTURED_SCOPES_LIMIT_PER_MINUTE):
        bucket.acquire()
    waited = bucket.wait_time()
    check(waited > 0, "rate limit: structured-scopes bucket (50/min) blocks the 51st rapid request",
          f"wait={waited}")
    bucket.acquire()
    check(50 in bucket_clock.sleeps or any(abs(s - 1.2) < 0.01 for s in bucket_clock.sleeps),
          "rate limit: bucket sleeps ~1.2s (60/50) before allowing the next request", str(bucket_clock.sleeps))


def test_token_redaction_everywhere() -> None:
    client = make_client(lambda m, u, h: (500, {}, b"Basic crusDNbTpkdW1teS10b2tlbg== dummy-token-do-not-print researcher1"))
    try:
        client.list_programs()
        bad("persistent 500 must raise HackerOneUnavailableError")
    except HackerOneUnavailableError as exc:
        text = str(exc)
        check("dummy-token-do-not-print" not in text and "researcher1" not in text and "Basic crus" not in text,
              "redaction: token, username and Basic blob stripped from errors", text)

    snapshot = fetch_program_snapshot(make_client(fixture_transport()), "acme")
    manifest = build_manifest(snapshot)
    blob = json.dumps(manifest) + json.dumps(snapshot.raw_program)
    check("dummy-token-do-not-print" not in blob and "researcher1" not in blob
          and "Authorization" not in blob,
          "redaction: manifest/snapshot contain no credentials or auth headers")


def run_scope_gate(program_dir: Path, target: str, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [PY, "-I", str(REPO / "core" / "scripts" / "scope-check.py"), str(program_dir), target, "--json", *extra],
        capture_output=True, text=True, timeout=30, check=False,
    )


def test_scope_enforcement_integration() -> None:
    snapshot = fetch_program_snapshot(make_client(fixture_transport()), "acme")
    manifest = build_manifest(snapshot)
    with tempfile.TemporaryDirectory() as tmp:
        program_dir = Path(tmp) / "acme"
        write_workspace(program_dir, snapshot, manifest)

        def expect(target: str, allowed: bool, label: str, *extra: str) -> None:
            result = run_scope_gate(program_dir, target, *extra)
            got = result.returncode == 0
            check(got == allowed, f"scope gate: {label}", f"exit={result.returncode} out={result.stdout[:200]}")

        expect("https://api.example.com/", True, "URL structured scope in scope")
        expect("https://www.example.com/", True, "wildcard structured scope covers subdomain")
        expect("https://example.com/", True, "apex DOMAIN structured scope covers apex")
        expect("https://internal.example.com/", False,
               "eligible_for_submission=false asset denied even under wildcard")
        expect("https://foo.staging.example.com/", False,
               "missing-eligibility asset denied (fail closed)")
        expect("https://unrelated.example.net/", False, "unrelated host denied")
        expect("http://203.0.113.10/", True, "IP structured scope in scope")

        # Stale snapshot must fail closed (exit 2), fresh TTL override must pass again.
        manifest_path = program_dir / "scope" / "program-intelligence.json"
        stale = json.loads(manifest_path.read_text(encoding="utf-8"))
        stale["hackerone"]["retrieved_at"] = "2020-01-01T00:00:00Z"
        stale["extracted_at"] = "2020-01-01T00:00:00Z"
        stale["policy"]["retrieved_at"] = "2020-01-01T00:00:00Z"
        manifest_path.write_text(json.dumps(stale), encoding="utf-8")
        result = run_scope_gate(program_dir, "https://api.example.com/")
        check(result.returncode == 2 and "stale" in result.stdout.lower(),
              "scope gate: stale HackerOne snapshot fails closed (exit 2)", result.stdout[:300])
        result = run_scope_gate(program_dir, "https://api.example.com/", "--max-age-hours", "100000")
        check(result.returncode == 0, "scope gate: explicit --max-age-hours override re-authorizes fresh-enough snapshot")


def test_staleness_helpers() -> None:
    snapshot = fetch_program_snapshot(make_client(fixture_transport()), "acme")
    manifest = build_manifest(snapshot)
    check(snapshot_is_stale(manifest) is False, "staleness: fresh API manifest is not stale")
    check(snapshot_is_stale({"scope": {}}) is False, "staleness: legacy manifest without hackerone block untouched")
    broken = json.loads(json.dumps(manifest))
    broken["hackerone"]["fetch_status"] = "failed"
    check(snapshot_is_stale(broken) is True, "staleness: failed fetch_status is stale/fail-closed")


def test_unavailable_and_no_partial_write() -> None:
    def boom(method, url, headers):
        raise OSError("connection refused (dummy-token-do-not-print)")

    client = make_client(boom)
    with tempfile.TemporaryDirectory() as tmp:
        program_dir = Path(tmp) / "acme"
        (program_dir / "scope").mkdir(parents=True)
        sentinel = program_dir / "scope" / "program-intelligence.json"
        sentinel.write_text('{"previous": "good manifest"}\n', encoding="utf-8")
        try:
            fetch_program_snapshot(client, "acme")
            bad("transport failure must raise HackerOneUnavailableError")
        except HackerOneUnavailableError as exc:
            check("dummy-token-do-not-print" not in str(exc),
                  "unavailable: transport error redacted")
        # fetch_program_snapshot writes nothing; the CLI layer only calls
        # write_workspace after a fully successful fetch.
        check(sentinel.read_text(encoding="utf-8") == '{"previous": "good manifest"}\n',
              "unavailable: previous manifest untouched (no partial snapshot written)")


def test_schema_validation() -> None:
    try:
        import jsonschema
    except ImportError:
        print("SKIP  jsonschema not installed; schema validation skipped")
        return
    snapshot = fetch_program_snapshot(make_client(fixture_transport()), "acme")
    manifest = build_manifest(snapshot)
    schema = json.loads((REPO / "core/bug-bounty/schemas/program-intelligence.schema.json").read_text(encoding="utf-8"))
    try:
        jsonschema.validate(manifest, schema)
        ok("schema: API-derived manifest validates against program-intelligence.schema.json")
    except Exception as exc:  # noqa: BLE001
        bad("schema: manifest validation", str(exc)[:300])
    from engine.program_intelligence import normalized_program_document

    schema2 = json.loads((REPO / "core/bug-bounty/schemas/hackerone-program.schema.json").read_text(encoding="utf-8"))
    try:
        jsonschema.validate(normalized_program_document(snapshot), schema2)
        ok("schema: normalized document validates against hackerone-program.schema.json")
    except Exception as exc:  # noqa: BLE001
        bad("schema: normalized document validation", str(exc)[:300])


def test_cli_mock_end_to_end() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        program_dir = Path(tmp) / "acme"
        result = subprocess.run(
            [PY, "-I", str(REPO / "core" / "scripts" / "hackerone-api.py"),
             "--mock-dir", str(FIXTURES),
             "fetch-program", "acme", "--program-dir", str(program_dir), "--no-cache"],
            capture_output=True, text=True, timeout=60, check=False,
            env={"PATH": "/usr/bin:/bin"},
        )
        check(result.returncode == 0, "CLI(mock): fetch-program succeeds offline", result.stderr[:400])
        if result.returncode != 0:
            return
        payload = json.loads(result.stdout)
        check(payload["counts"]["structured_scopes_total"] == 7,
              "CLI(mock): all structured-scope pages fetched", str(payload.get("counts")))
        manifest_path = program_dir / "scope" / "program-intelligence.json"
        check(manifest_path.is_file(), "CLI(mock): program-intelligence.json written")
        gate = run_scope_gate(program_dir, "https://api.example.com/")
        check(gate.returncode == 0, "CLI(mock): written manifest passes the real scope gate")
        gate = run_scope_gate(program_dir, "https://internal.example.com/")
        check(gate.returncode == 1, "CLI(mock): ineligible asset denied by the real scope gate")

        # auth-check / programs / scopes subcommands in mock mode.
        for args, needle in (
            (["auth-check"], "mock"),
            (["programs"], "initech"),
            (["structured-scopes", "acme"], "203.0.113.10"),
            (["scope-exclusions", "acme"], "Missing security headers"),
            (["weaknesses", "acme"], "cwe-352"),
        ):
            r = subprocess.run(
                [PY, "-I", str(REPO / "core" / "scripts" / "hackerone-api.py"),
                 "--mock-dir", str(FIXTURES), *args],
                capture_output=True, text=True, timeout=60, check=False,
                env={"PATH": "/usr/bin:/bin"},
            )
            check(r.returncode == 0 and needle in r.stdout, f"CLI(mock): {' '.join(args)} works",
                  r.stderr[:200])


def test_credential_store_file_and_resolution() -> None:
    from engine.hackerone_credentials import (
        parse_credentials_file,
        resolve_field,
        write_credentials_file,
    )

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "sub" / "hackerone-credentials.env"
        write_credentials_file(path, username="storeduser", token="storedtoken")
        check((path.stat().st_mode & 0o777) == 0o600,
              "credential store: fallback file written mode 0600")
        check((path.parent.stat().st_mode & 0o777) == 0o700,
              "credential store: parent dir written mode 0700")
        parsed = parse_credentials_file(path)
        check(parsed == {"H1_USERNAME": "storeduser", "H1_API_TOKEN": "storedtoken"},
              "credential store: file parses back")

        # Group/world-readable store files must be refused (fail closed).
        path.chmod(0o644)
        try:
            parse_credentials_file(path)
            bad("credential store: world-readable file must be refused")
        except ValueError as exc:
            check("chmod 600" in str(exc), "credential store: insecure permissions refused with fix hint")
        path.chmod(0o600)

        # Resolution precedence: env > injected keychain > injected pass > file.
        check(resolve_field("H1_USERNAME", {"H1_USERNAME": "envuser"},
                            file_path=path, keychain=lambda f: "kcuser") == "envuser",
              "credential store: environment wins over store")
        check(resolve_field("H1_USERNAME", {}, file_path=path,
                            keychain=lambda f: "kcuser") == "kcuser",
              "credential store: keychain wins over file when env absent")
        check(resolve_field("H1_API_TOKEN", {}, file_path=path,
                            keychain=lambda f: None,
                            pass_lookup_fn=lambda f: "passtoken") == "passtoken",
              "credential store: pass wins over file when keychain absent")
        check(resolve_field("H1_API_TOKEN", {}, file_path=path) == "storedtoken",
              "credential store: file used when no env/keychain/pass")
        check(resolve_field("H1_API_TOKEN", {}, file_path=path, use_store=False) == "",
              "credential store: BBO_NO_CREDENTIAL_STORE path (use_store=False) reads env only")


def test_credential_setup_cli_file_backend() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        env = {"PATH": "/usr/bin:/bin", "HOME": tmp}
        setup = subprocess.run(
            [PY, "-I", str(REPO / "core" / "scripts" / "setup-hackerone-credentials.py"),
             "setup", "--backend", "file"],
            input="cliuser\nclitoken-secret\nclitoken-secret\n",
            capture_output=True, text=True, timeout=60, check=False, env=env,
        )
        check(setup.returncode == 0, "setup CLI: one-time file setup succeeds", setup.stderr[:300])
        check("clitoken-secret" not in setup.stdout and "clitoken-secret" not in setup.stderr,
              "setup CLI: token never printed")
        creds = Path(tmp) / ".bug-bounty-operator" / "hackerone-credentials.env"
        check(creds.is_file() and (creds.stat().st_mode & 0o777) == 0o600,
              "setup CLI: stored outside repo at ~/.bug-bounty-operator/ mode 0600")
        # The shared loader (fresh process, that HOME, no env vars) finds them.
        probe = subprocess.run(
            [PY, "-I", "-c",
             "import sys; sys.path.insert(0, r'" + str(REPO / "core") + "');"
             "from engine.hackerone_client import load_credentials;"
             "c = load_credentials(); print(c.username)"],
            capture_output=True, text=True, timeout=60, check=False, env=env,
        )
        check(probe.returncode == 0 and probe.stdout.strip() == "cliuser",
              "setup CLI: client auto-loads stored credentials in a fresh process",
              (probe.stdout + probe.stderr)[:300])
        status = subprocess.run(
            [PY, "-I", str(REPO / "core" / "scripts" / "setup-hackerone-credentials.py"), "status"],
            capture_output=True, text=True, timeout=60, check=False, env=env,
        )
        check(status.returncode == 0 and "file: configured" in status.stdout
              and "clitoken-secret" not in status.stdout,
              "setup CLI: status reports source without printing secrets")
        remove = subprocess.run(
            [PY, "-I", str(REPO / "core" / "scripts" / "setup-hackerone-credentials.py"), "remove"],
            capture_output=True, text=True, timeout=60, check=False, env=env,
        )
        check(remove.returncode == 0 and not creds.exists(),
              "setup CLI: remove deletes the stored file")


def main() -> int:
    test_auth_header_and_repr()
    test_missing_and_invalid_auth()
    test_program_not_found()
    test_pagination()
    test_structured_scope_parsing_and_types()
    test_eligibility_partition()
    test_scope_exclusions_parsing()
    test_weaknesses_parsing()
    test_rate_limit_retry_and_buckets()
    test_token_redaction_everywhere()
    test_scope_enforcement_integration()
    test_staleness_helpers()
    test_unavailable_and_no_partial_write()
    test_schema_validation()
    test_credential_store_file_and_resolution()
    test_credential_setup_cli_file_backend()
    test_cli_mock_end_to_end()
    print(f"\nRESULT  passed={PASS} failed={FAIL}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
