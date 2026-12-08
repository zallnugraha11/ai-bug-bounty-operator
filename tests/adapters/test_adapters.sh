#!/usr/bin/env bash
# Adapter conformance tests. Verifies that each platform adapter carries the
# shared capability in a form that platform actually accepts.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_N=0; FAIL_N=0
pass() { PASS_N=$((PASS_N+1)); printf 'PASS  %s\n' "$*"; }
fail() { FAIL_N=$((FAIL_N+1)); printf 'FAIL  %s\n' "$*"; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/bbo-adp-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "== Shared core =="
[[ -f "$REPO_ROOT/core/bug-bounty/WORKFLOW.md" ]] && pass "workflow present" || fail "workflow missing"
n_agents=$(find "$REPO_ROOT/agents" -name '*.md' | wc -l)
[[ "$n_agents" -eq 8 ]] && pass "8 shared agent definitions" || fail "expected 8 agents, found $n_agents"
n_classes=$(find "$REPO_ROOT/core/payload-library" -mindepth 1 -maxdepth 1 -type d -name '*' -not -name 'payload-notes' | wc -l)
[[ "$n_classes" -eq 11 ]] && pass "11 payload classes" || fail "expected 11 payload classes, found $n_classes"

echo
echo "== OpenCode adapter =="
for f in "$REPO_ROOT/adapters/opencode/AGENTS.fragment.md" "$REPO_ROOT/adapters/opencode/opencode.jsonc.example"; do
  [[ -s "$f" ]] && pass "present: $(basename "$f")" || fail "missing: $(basename "$f")"
done
# The shared agents ARE the OpenCode format; confirm they still carry the keys
# OpenCode requires and nothing was degraded into a Claude-only shape.
bad=0
for f in "$REPO_ROOT"/agents/*.md; do
  grep -qE '^description:' "$f" || { fail "opencode agent without description: $(basename "$f")"; bad=1; }
  grep -qE '^mode:' "$f" || { fail "opencode agent without mode: $(basename "$f")"; bad=1; }
done
((bad==0)) && pass "all shared agents keep OpenCode frontmatter (description + mode)"
grep -q 'hexstrike' "$REPO_ROOT/adapters/opencode/opencode.jsonc.example" \
  && pass "example config shows the HexStrike MCP entry" || fail "example config lacks HexStrike"

echo
echo "== Claude Code adapter =="
if python3 -I "$REPO_ROOT/tools/convert-agents.py" "$REPO_ROOT/agents" \
     "$REPO_ROOT/adapters/claude-code/agents" --check >"$WORK/gen.log" 2>&1; then
  pass "generated agents are in sync with the shared core"
else
  fail "generated agents are stale (run tools/convert-agents.py)"; sed 's/^/      /' "$WORK/gen.log"
fi

cc_bad=0
for f in "$REPO_ROOT"/adapters/claude-code/agents/*.md; do
  grep -qE '^name: [a-z]' "$f" || { fail "no name: $(basename "$f")"; cc_bad=1; }
  grep -qE '^description: \S' "$f" || { fail "no description: $(basename "$f")"; cc_bad=1; }
  grep -qE '^tools: \S' "$f" || { fail "no tools: $(basename "$f")"; cc_bad=1; }
  # OpenCode-only keys must not leak into a Claude Code file.
  if grep -qE '^(mode|steps|permissions):' "$f"; then
    fail "opencode-only frontmatter leaked: $(basename "$f")"; cc_bad=1
  fi
done
((cc_bad==0)) && pass "all Claude Code agents have valid name/description/tools and no OpenCode-only keys"

# Denied capabilities must actually disappear from the tool list.
api_tools=$(grep -m1 '^tools:' "$REPO_ROOT/adapters/claude-code/agents/api-security.md")
case "$api_tools" in
  *WebFetch*) fail "api-security keeps WebFetch although browser is denied" ;;
  *) pass "denied browser capability removed from api-security tools" ;;
esac
case "$api_tools" in
  *Task*) fail "api-security keeps Task although subagent is denied" ;;
  *) pass "denied subagent capability removed from api-security tools" ;;
esac
grep -q 'Permission constraints' "$REPO_ROOT/adapters/claude-code/agents/api-security.md" \
  && pass "unexpressed deny rules documented in the agent body" \
  || fail "deny rules were silently dropped"

[[ -s "$REPO_ROOT/adapters/claude-code/CLAUDE.fragment.md" ]] && pass "CLAUDE.md fragment present" || fail "CLAUDE.md fragment missing"
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert "hexstrike-ai" in d["mcpServers"]' \
  "$REPO_ROOT/adapters/claude-code/mcp.hexstrike.json" \
  && pass "MCP config is valid JSON with the hexstrike server" || fail "MCP config invalid"

mkdir -p "$WORK/skills"
if python3 -I "$REPO_ROOT/tools/convert-skills.py" "$REPO_ROOT/core/skills" "$WORK/skills" >"$WORK/skills.log" 2>&1; then
  n=$(find "$WORK/skills" -name SKILL.md | wc -l)
  [[ "$n" -eq 10 ]] && pass "10 skills materialise for Claude Code ($n SKILL.md)" || fail "expected 10 skills, got $n"
else
  fail "skill conversion failed"; sed 's/^/      /' "$WORK/skills.log"
fi

echo
echo "== GitHub Copilot adapter =="
cp="$REPO_ROOT/adapters/github-copilot/copilot-instructions.md"
[[ -s "$cp" ]] && pass "repository instructions present" || fail "repository instructions missing"
grep -q 'scope-check.py' "$cp" && pass "instructions reference the scope gate" || fail "instructions omit the scope gate"
grep -qi 'hard limits' "$cp" && pass "instructions state the hard limits" || fail "instructions omit the hard limits"
grep -qi 'copilot does not support\|does not support opencode-style' "$cp" \
  && pass "limitations documented honestly" || fail "unsupported features not disclosed"

echo
echo "== Cross-adapter consistency =="
# Every adapter must point at the same shared scope gate and workflow, so a hunt
# cannot silently run under different rules depending on the terminal.
for f in "$REPO_ROOT/adapters/claude-code/CLAUDE.fragment.md" \
         "$REPO_ROOT/adapters/github-copilot/copilot-instructions.md" \
         "$REPO_ROOT/adapters/opencode/AGENTS.fragment.md"; do
  grep -q 'scope-check.py' "$f" && pass "scope gate referenced: $(basename "$f")" || fail "scope gate missing: $(basename "$f")"
  grep -q 'WORKFLOW.md' "$f" && pass "workflow referenced: $(basename "$f")" || fail "workflow missing: $(basename "$f")"
done

echo
printf 'RESULT  passed=%d failed=%d\n' "$PASS_N" "$FAIL_N"
[[ $FAIL_N -eq 0 ]]
