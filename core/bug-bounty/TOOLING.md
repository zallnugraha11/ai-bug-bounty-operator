# Tooling and Environment

## Verified environment

| Item | Value |
| --- | --- |
| OpenCode | `v2.4.5` |
| Config | `~/.config/opencode/opencode.json`, `opencode.jsonc`, `opencode.json.bak` |
| Agent format | V2 Markdown agents in `~/.config/opencode/agents/` |
| Skills | 10 existing security skills in `~/.config/opencode/skills/` (unchanged) |
| Workspace | `~/Documents/hackerone/` |
| MCP | `hexstrike-ai` connected |
| HexStrike API | `http://localhost:8888`, health `ok`, version `6.0.0` |

OpenCode configuration is **not modified** by this implementation. The existing
MCP entries in `opencode.jsonc` and the legacy backup remain untouched.

## Native tools detected

Core:

```text
nmap sqlmap gobuster ffuf nuclei subfinder httpx amass dnsx katana
whatweb nikto dirb wafw00f hakrawler shuffledns interactsh-client
openssl dig whois curl jq python3 node npm git gh
chromium
```

Useful project helpers:

```text
~/.bug-bounty-operator/core/scripts/scope-check.py
~/.bug-bounty-operator/core/scripts/new-program.sh
~/.bug-bounty-operator/core/scripts/cvss.py
~/.bug-bounty-operator/core/scripts/validate-setup.py
```

## Missing tools and fallbacks

| Missing | Fallback |
| --- | --- |
| `gau` | Wayback CDX API via `curl`; `katana`; Common Crawl index |
| `waybackurls` | Wayback CDX API via `curl` |
| `assetfinder` | `subfinder`, `amass -passive` |
| `findomain` | `subfinder`, `amass -passive` |
| `gospider` | `katana`, `hakrawler` |
| `linkfinder` | Download JS and grep endpoint/URL patterns with Python |
| `jsluice`, `subjs`, `getJS` | `katana -jc`, `hakrawler`, manual JS parsing |
| `anew`, `qsreplace`, `uro` | `sort -u`, Python one-liners, `jq` |
| `gf` | Targeted Python/grep patterns |
| `massdns` | `dnsx`, `shuffledns` |
| `yq` | Python YAML, `jq` for JSON |

Do not install a tool just to fill a gap unless the user approves it. Document
the fallback in `recon/recon-summary.md`.

## HexStrike

HexStrike is optional. It is currently healthy and exposes a large tool catalog
(including `arjun`, `dalfox`, `feroxbuster`, `sqlmap`, `nuclei`, `httpx`,
`subfinder`, `katana`, `wafw00f`, `hashcat`, `searchsploit`, and others).

Rules:

- Use native tools first for simple, auditable commands.
- Use HexStrike when it adds a capability (for example `arjun` for parameter
  discovery or `dalfox` for targeted XSS verification).
- Do not run a HexStrike "scan everything" workflow.
- Do not change MCP configuration.
- If HexStrike is down, continue with native tools and record the limitation.

## Rate limits

Use the centralized rate-budget controller for every active request (native CLI
and HexStrike MCP tools):

```bash
python3 ~/.bug-bounty-operator/core/scripts/rate-budget.py <program-dir> acquire '<url>' --agent <agent> --tool <tool>
python3 ~/.bug-bounty-operator/core/scripts/rate-budget.py <program-dir> record '<url>' --agent <agent> --tool <tool> --status <code>
```

Default ceiling unless the program is stricter:

- 2 requests/second per host.
- 5 concurrent connections.
- No sustained bursts.
- Stop on `429`, `503`, or repeated timeouts; back off and record in `testing/rate-budget-log.jsonl`.

Recommended flags:

```bash
httpx -rate-limit 2 -threads 5
ffuf -rate 20 -t 5
nuclei -rate-limit 20 -concurrency 5
sqlmap --delay=1 --timeout=10 --retries=1
nmap --max-rate 50
```

Do not raise concurrency or rate to "get through" a WAF or rate limiter.

## Tool selection by phase

| Phase | Primary tools |
| --- | --- |
| Program intelligence | `curl`, `jq`, `python3`, `webfetch` |
| Passive recon | `subfinder`, `amass -passive`, `curl` (crt.sh), `dig`, `whois` |
| HTTP discovery | `httpx`, `whatweb`, `wafw00f` |
| Crawling | `katana`, `hakrawler` |
| Content discovery | `ffuf`, `gobuster`, `feroxbuster` (small wordlists) |
| API specs | `curl`, `jq`, `python3` |
| Web testing | `curl`, `ffuf`, targeted `nuclei`, `sqlmap` safe flags, `dalfox` targeted |
| API testing | `curl`, `jq`, `ffuf`, GraphQL introspection |
| JWT | `jwt_tool` if available, `hashcat -m 16500`, targeted `nuclei` |
| Validation | `curl`, `diff`, `jq`, `sha256sum` |
| Reporting | `python3 cvss.py`, Markdown template |

## Safe command patterns

Baseline HTTP request:

```bash
curl -sS -D response.headers -o response.body \
  -w 'status=%{http_code} bytes=%{size_download} time=%{time_total}\n' \
  '<url>'
```

Two-account authorization check:

```bash
# Capture a sanitized request for each researcher-controlled account.
curl -sS -H "Authorization: Bearer $TEST_USER_A_TOKEN" '<object-url>'
curl -sS -H "Authorization: Bearer $TEST_USER_B_TOKEN" '<object-url>'
```

SQLi validation without extraction:

```bash
sqlmap -u '<url>' --batch --level=1 --risk=1 --delay=1 --timeout=10 \
  --technique=BEU --parse-errors --output-dir=testing/sqlmap/<id>
```

JWT offline check:

```bash
hashcat -m 16500 -a 0 token.txt /usr/share/wordlists/rockyou.txt
```

Use a small wordlist and a time limit. Do not run unbounded cracking.

## Prohibited commands

These are blocked by agent permissions and must not be improvised around:

```text
sqlmap --dump / --dump-all / --os-shell / --os-pwn / --file-read / --file-write
sqlmap --sql-shell / --passwords
hydra, medusa, patator, responder, msfconsole, msfvenom, setoolkit
aircrack-ng, airodump-ng, aireplay-ng
rm -rf, mkfs, dd of=/dev/*, shutdown, reboot, poweroff
iptables, nft, ufw, systemctl, service
git push, gh issue create, gh pr create
```

Also avoid:

- `nmap` DoS/NSE scripts;
- `nikto -Tuning 9`;
- `nuclei -dast` unless the policy explicitly allows intrusive templates;
- high-rate `ffuf`/`gobuster`;
- `curl -X DELETE` against production records;
- uploading webshells, malware, or polyglot executables.

## Logging

Every active command goes to `testing/execution-log.md`:

```text
2026-12-08T16:00:00Z | phase=recon | https://app.example.com | httpx ... | scope=IN_SCOPE | 200 | 42 live hosts | recon/live-hosts.txt
```

Record failures too. A negative result is evidence.

## Limitations

- Agent permissions are guardrails, not an OS sandbox. Prompt discipline and
  the scope gate remain essential.
- No browser MCP is configured; HackerOne pages that require JavaScript or login
  must be supplied by the user as a policy export.
- Burp Suite is available as a GUI, but the agents use CLI/curl. Raw Burp
  requests can be imported into the workspace manually.
- HexStrike's `jwt-analyzer` is not reported available; use `jwt_tool`,
  `hashcat`, or targeted scripts.
- The tool inventory can change. Re-run the detection commands before relying on
  a missing/optional tool.
