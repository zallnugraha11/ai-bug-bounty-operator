#!/usr/bin/env bash
# Bug Bounty Operator — installation health check.
#
# Read-only. Never sends traffic to a target and never edits configuration.
# Exit 0 when there is no FAIL, 1 when anything FAILed.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_HOME="${HOME}"
WORKSPACE=""
RUN_SCOPE_TESTS=0
RUNTIME=1

PASS_N=0; WARN_N=0; FAIL_N=0
pass() { PASS_N=$((PASS_N+1)); printf 'PASS  %s\n' "$*"; }
warn() { WARN_N=$((WARN_N+1)); printf 'WARN  %s\n' "$*"; }
fail() { FAIL_N=$((FAIL_N+1)); printf 'FAIL  %s\n' "$*"; }

usage() {
  cat <<'EOF'
Usage: ./doctor.sh [--home PATH] [--workspace PATH] [--scope-tests] [--no-runtime]

  --home PATH       Inspect a different HOME (for testing)
  --workspace PATH  Program workspace root (default: <home>/Documents/hunt/hackerone)
  --scope-tests     Run the scope-enforcement test suite
  --no-runtime      Skip checks that invoke installed AI terminals
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --home)      TARGET_HOME="${2:-}"; shift 2 ;;
    --workspace) WORKSPACE="${2:-}"; shift 2 ;;
    --scope-tests) RUN_SCOPE_TESTS=1; shift ;;
    --no-runtime)  RUNTIME=0; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           usage >&2; echo "FAIL  unknown argument: $1"; exit 2 ;;
  esac
done

[[ -d "$TARGET_HOME" ]] || { echo "FAIL  home not found: $TARGET_HOME"; exit 2; }
TARGET_HOME="$(cd "$TARGET_HOME" && pwd)"
WORKSPACE="${WORKSPACE:-${TARGET_HOME}/Documents/hunt/hackerone}"
STATE="${TARGET_HOME}/.bug-bounty-operator"
MANIFEST="${STATE}/manifest.tsv"

echo "Bug Bounty Operator doctor"
echo "repo:      $REPO_ROOT"
echo "home:      $TARGET_HOME"
echo "workspace: $WORKSPACE"
echo

# ------------------------------------------------------------- 1. repo integrity
echo "== Repository integrity =="
EXPECTED_AGENTS=(api-security attack-path bug-bounty-operator program-intelligence \
                 recon report-writer validation web-security)
missing_agents=0
for a in "${EXPECTED_AGENTS[@]}"; do
  [[ -f "$REPO_ROOT/agents/${a}.md" ]] || { fail "missing agent definition: agents/${a}.md"; missing_agents=1; }
done
((missing_agents==0)) && pass "${#EXPECTED_AGENTS[@]} agent definitions present"

bad_fm=0
for f in "$REPO_ROOT"/agents/*.md; do
  head -1 "$f" | grep -q '^---$' || { fail "no frontmatter: $(basename "$f")"; bad_fm=1; }
  grep -qE '^description:[[:space:]]*\S' "$f" || { fail "no description: $(basename "$f")"; bad_fm=1; }
  grep -qE '^mode:[[:space:]]*(primary|subagent)' "$f" || warn "no explicit mode: $(basename "$f")"
done
((bad_fm==0)) && pass "agent frontmatter parses (description + mode present)"

bad_skills=0
for d in "$REPO_ROOT"/core/skills/*/; do
  [[ -f "${d}SKILL.md" ]] || { fail "skill without SKILL.md: $d"; bad_skills=1; continue; }
  grep -qE '^description:' "${d}SKILL.md" || { fail "skill without description: $d"; bad_skills=1; }
done
n_skills=$(find "$REPO_ROOT/core/skills" -mindepth 1 -maxdepth 1 -type d | wc -l)
((bad_skills==0)) && pass "$n_skills shared skills intact (never modified by this project)"

# --------------------------------------------------------------- 2. payload lib
echo
echo "== Payload library =="
EXPECTED_CLASSES=(api authentication authorization file-upload jwt lfi rce sqli ssrf ssti xss)
missing_lib=0
for c in "${EXPECTED_CLASSES[@]}"; do
  [[ -s "$REPO_ROOT/core/payload-library/${c}/payloads.md" ]] || { fail "missing payload class: ${c}"; missing_lib=1; }
done
((missing_lib==0)) && pass "${#EXPECTED_CLASSES[@]} payload classes present"
[[ -d "$REPO_ROOT/core/payload-library/payload-notes" ]] \
  && pass "payload notes present ($(find "$REPO_ROOT/core/payload-library/payload-notes" -type f | wc -l) files)" \
  || fail "payload-notes directory missing"

# ------------------------------------------------------------------- 3. scripts
echo
echo "== Scripts =="
for s in "$REPO_ROOT"/core/scripts/*; do
  case "$s" in
    *.py)
      if python3 -I -c 'import ast,sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$s" 2>/dev/null; then
        pass "python syntax ok: $(basename "$s")"
      else
        fail "python syntax error: $(basename "$s")"
      fi ;;
    *.sh)
      if bash -n "$s" 2>/dev/null; then pass "shell syntax ok: $(basename "$s")"; else fail "shell syntax error: $(basename "$s")"; fi ;;
  esac
done
for s in "$REPO_ROOT"/install.sh "$REPO_ROOT"/update.sh "$REPO_ROOT"/uninstall.sh "$REPO_ROOT"/doctor.sh; do
  [[ -f "$s" ]] || { fail "missing $(basename "$s")"; continue; }
  [[ -x "$s" ]] && pass "executable: $(basename "$s")" || warn "not executable: $(basename "$s") (chmod +x)"
  bash -n "$s" 2>/dev/null || fail "shell syntax error: $(basename "$s")"
done

# ------------------------------------------------------- 4. scope enforcement
echo
echo "== Scope enforcement =="
if [[ $RUN_SCOPE_TESTS -eq 1 ]]; then
  if [[ -f "$REPO_ROOT/tests/scope/test_scope.py" ]]; then
    if python3 -I "$REPO_ROOT/tests/scope/test_scope.py" >/tmp/.bbo-scope.$$ 2>&1; then
      pass "scope-enforcement test suite: $(grep -c '^PASS' /tmp/.bbo-scope.$$ || true) cases passed"
    else
      fail "scope-enforcement test suite failed:"; sed 's/^/      /' /tmp/.bbo-scope.$$ >&2
    fi
    rm -f /tmp/.bbo-scope.$$
  else
    warn "scope test suite not found; skipped"
  fi
else
  warn "scope test suite not run (use --scope-tests)"
fi

# ---------------------------------------------------------------- 5. installed
echo
echo "== Installed components =="
if [[ -f "$MANIFEST" ]]; then
  pass "install manifest found ($(wc -l <"$MANIFEST") entries)"
  missing_n=0
  while IFS=$'\t' read -r plat kind path rest; do
    case "$kind" in
      file|block|unchanged|local-edit) [[ -e "$path" ]] || { fail "manifest path missing: ${path#"$TARGET_HOME"/}"; missing_n=$((missing_n+1)); } ;;
    esac
  done <"$MANIFEST"
  ((missing_n==0)) && pass "all recorded files are present"
else
  warn "no install manifest at ${MANIFEST#"$TARGET_HOME"/} (repo-only checkout, nothing installed yet)"
fi

managed_blocks() {
  local f="$1"
  [[ -f "$f" ]] || { echo 0; return; }
  grep -cF '<!-- BEGIN bug-bounty-operator -->' "$f" 2>/dev/null || echo 0
}
bb="$TARGET_HOME/.config/opencode/AGENTS.md"
[[ -f "$bb" ]] && { n=$(managed_blocks "$bb"); [[ "$n" -eq 1 ]] && pass "opencode AGENTS.md has exactly one managed block" || fail "opencode AGENTS.md has $n managed blocks (expected 1)"; }
cm="$WORKSPACE/CLAUDE.md"
[[ -f "$cm" ]] && { n=$(managed_blocks "$cm"); [[ "$n" -eq 1 ]] && pass "workspace CLAUDE.md has exactly one managed block" || fail "workspace CLAUDE.md has $n managed blocks (expected 1)"; }

# --------------------------------------------------------------- 6. adapters
echo
echo "== Adapters =="
if command -v python3 >/dev/null 2>&1; then
  if python3 -I "$REPO_ROOT/tools/convert-agents.py" "$REPO_ROOT/agents" \
       "$REPO_ROOT/adapters/claude-code/agents" --check >/tmp/.bbo-adapt.$$ 2>&1; then
    pass "Claude Code agents match shared core ($(grep -c '^PASS' /tmp/.bbo-adapt.$$ || true) files)"
  else
    fail "Claude Code agents out of sync with shared core; run tools/convert-agents.py"
    sed 's/^/      /' /tmp/.bbo-adapt.$$ >&2
  fi
  rm -f /tmp/.bbo-adapt.$$
else
  warn "python3 missing; adapter check skipped"
fi
[[ -s "$REPO_ROOT/adapters/claude-code/CLAUDE.fragment.md" ]] && pass "Claude Code instructions fragment present" || fail "Claude Code fragment missing"
[[ -s "$REPO_ROOT/adapters/github-copilot/copilot-instructions.md" ]] && pass "Copilot instructions present" || fail "Copilot instructions missing"
[[ -s "$REPO_ROOT/adapters/opencode/AGENTS.fragment.md" ]] && pass "OpenCode instructions fragment present" || fail "OpenCode fragment missing"

# ----------------------------------------------------------------- runtime
echo
echo "== Runtime =="
if [[ $RUNTIME -eq 0 ]]; then
  warn "runtime checks skipped (--no-runtime)"
else
  if command -v opencode >/dev/null 2>&1; then
    if timeout 60 opencode debug agents >/tmp/.bbo-oc.$$ 2>&1; then
      pass "opencode recognises agent definitions"
      # Report agents we expect that opencode does not list.
      for a in "${EXPECTED_AGENTS[@]}"; do
        grep -q "$a" /tmp/.bbo-oc.$$ || warn "opencode did not list agent: $a"
      done
    else
      warn "opencode debug agents failed (run it manually to see why)"
    fi
    rm -f /tmp/.bbo-oc.$$
  else
    warn "opencode not installed"
  fi
  command -v claude >/dev/null 2>&1 && pass "claude CLI found" || warn "claude CLI not installed"
  command -v code   >/dev/null 2>&1 && pass "VS Code found (Copilot host)" || warn "VS Code not installed"
fi

# --------------------------------------------------------------------- MCP
echo
echo "== MCP =="
mcp_cfg=0
for f in "$TARGET_HOME/.config/opencode/opencode.json" "$TARGET_HOME/.config/opencode/opencode.jsonc" "$WORKSPACE/.mcp.json"; do
  [[ -f "$f" ]] && grep -qs 'hexstrike\|mcpServers' "$f" && mcp_cfg=1
done
if [[ $mcp_cfg -eq 1 ]]; then
  pass "an MCP configuration referencing HexStrike/mcpServers was found"
  if curl -s -m 3 -o /dev/null "http://localhost:8888/" 2>/dev/null; then
    pass "HexStrike responding on localhost:8888"
  else
    warn "HexStrike configured but not responding on localhost:8888 (start it before a hunt)"
  fi
else
  warn "no MCP configuration found; the workflow falls back to native tools"
fi

# --------------------------------------------------------------- optional tools
echo
echo "== Recon tooling =="
present=(); missing=()
for t in subfinder httpx nuclei ffuf sqlmap nmap katana amass dalfox feroxbuster arjun gau; do
  command -v "$t" >/dev/null 2>&1 && present+=("$t") || missing+=("$t")
done
pass "available: ${present[*]:-none}"
((${#missing[@]})) && warn "missing: ${missing[*]} (fallbacks in docs/ARCHITECTURE.md)"

echo
printf 'RESULT  PASS=%d WARN=%d FAIL=%d\n' "$PASS_N" "$WARN_N" "$FAIL_N"
[[ $FAIL_N -eq 0 ]] && { echo "Status: HEALTHY"; exit 0; } || { echo "Status: NEEDS ATTENTION"; exit 1; }
