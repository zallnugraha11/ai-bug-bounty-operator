#!/usr/bin/env bash
# Installer test suite. Runs entirely inside a temporary HOME so the real
# installation is never touched.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_N=0; FAIL_N=0
pass() { PASS_N=$((PASS_N+1)); printf 'PASS  %s\n' "$*"; }
fail() { FAIL_N=$((FAIL_N+1)); printf 'FAIL  %s\n' "$*"; }
assert_file()  { [[ -f "$1" ]] && pass "exists: $2" || fail "missing: $2"; }
assert_no_file(){ [[ ! -e "$1" ]] && pass "absent: $2" || fail "should be absent: $2"; }
assert_contains(){ if grep -qF -- "$2" "$1" 2>/dev/null; then pass "$3"; else fail "$3 (expected '$2' in $1)"; fi; }
assert_not_contains(){ if grep -qF -- "$2" "$1" 2>/dev/null; then fail "$3 (found '$2' in $1)"; else pass "$3"; fi; }
assert_count(){ local n; n="$(grep -cF -- "$2" "$1" 2>/dev/null || echo 0)"; [[ "$n" == "$3" ]] && pass "$4 ($n)" || fail "$4 (got $n, expected $3)"; }

TMP_HOME="$(mktemp -d "${TMPDIR:-/tmp}/bbo-test-XXXXXX")"
cleanup() { rm -rf "$TMP_HOME"; }
trap cleanup EXIT

echo "== Fixture: pre-existing user configuration =="
mkdir -p "$TMP_HOME/.config/opencode/agents" "$TMP_HOME/.config/opencode/skills/my-own-skill" "$TMP_HOME/.config/opencode/skills/hunt-sqli"
printf '# My personal instructions\nkeep-me-please\n' > "$TMP_HOME/.config/opencode/AGENTS.md"
printf '{"$schema":"https://opencode.ai/config.json","mcp":{"hexstrike-ai":{"type":"local","command":["/usr/bin/hexstrike_mcp"]}}}\n' \
  > "$TMP_HOME/.config/opencode/opencode.jsonc"
printf -- '---\nname: my-own-skill\ndescription: user skill that must survive\n---\nbody\n' \
  > "$TMP_HOME/.config/opencode/skills/my-own-skill/SKILL.md"
# A pre-existing skill with the same name as a preserved skill, but edited by the
# operator. It must NOT be overwritten.
printf -- '---\nname: hunt-sqli\ndescription: MY EDITED VERSION\n---\noperator edits\n' \
  > "$TMP_HOME/.config/opencode/skills/hunt-sqli/SKILL.md"

echo
echo "== 1. Dry run changes nothing =="
before="$(find "$TMP_HOME" -type f | sort | md5sum)"
"$REPO_ROOT/install.sh" --home "$TMP_HOME" --platform all --dry-run >/tmp/.bbo-dry.$$ 2>&1
dry_rc=$?
after="$(find "$TMP_HOME" -type f | sort | md5sum)"
[[ $dry_rc -eq 0 ]] && pass "dry run exit 0" || { fail "dry run exit $dry_rc"; sed 's/^/      /' /tmp/.bbo-dry.$$; }
[[ "$before" == "$after" ]] && pass "dry run wrote no files" || fail "dry run modified the filesystem"
assert_no_file "$TMP_HOME/.bug-bounty-operator/manifest.tsv" "dry run created no manifest"
rm -f /tmp/.bbo-dry.$$

echo
echo "== 2. Clean install (all platforms) =="
out="$(mktemp)"
if "$REPO_ROOT/install.sh" --home "$TMP_HOME" --platform all >"$out" 2>&1; then
  pass "installer exit 0"
else
  fail "installer failed"; sed 's/^/      /' "$out"
fi
assert_file "$TMP_HOME/.bug-bounty-operator/manifest.tsv" "install manifest"
assert_file "$TMP_HOME/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md" "core docs"
assert_file "$TMP_HOME/.bug-bounty-operator/core/scripts/scope-check.py" "core scripts"
assert_file "$TMP_HOME/.bug-bounty-operator/core/payload-library/xss/payloads.md" "payload library"
assert_file "$TMP_HOME/.config/opencode/agents/bug-bounty-operator.md" "opencode agents"
assert_file "$TMP_HOME/.claude/agents/bug-bounty-operator.md" "claude-code agents"
assert_file "$TMP_HOME/Documents/hackerone/.github/copilot-instructions.md" "copilot instructions"
assert_file "$TMP_HOME/Documents/hackerone/.mcp.json" "claude-code MCP config"
assert_file "$TMP_HOME/Documents/hackerone/CLAUDE.md" "workspace CLAUDE.md"

echo
echo "== 3. Configuration preservation =="
assert_contains "$TMP_HOME/.config/opencode/AGENTS.md" 'keep-me-please' "existing AGENTS.md content preserved"
assert_count "$TMP_HOME/.config/opencode/AGENTS.md" '<!-- BEGIN bug-bounty-operator -->' 1 "exactly one managed block"
assert_contains "$TMP_HOME/.config/opencode/skills/my-own-skill/SKILL.md" 'user skill that must survive' "unrelated user skill preserved"
assert_contains "$TMP_HOME/.config/opencode/skills/hunt-sqli/SKILL.md" 'MY EDITED VERSION' "pre-existing identical-name skill NOT overwritten"
assert_count "$TMP_HOME/.config/opencode/opencode.jsonc" 'hexstrike-ai' 1 "existing opencode.jsonc untouched"

echo
echo "== 4. Idempotency =="
if "$REPO_ROOT/install.sh" --home "$TMP_HOME" --platform all >"$out" 2>&1; then pass "second run exit 0"; else fail "second run failed"; sed 's/^/      /' "$out"; fi
assert_count "$TMP_HOME/.config/opencode/AGENTS.md" '<!-- BEGIN bug-bounty-operator -->' 1 "no duplicate managed block"
assert_count "$TMP_HOME/Documents/hackerone/CLAUDE.md" '<!-- BEGIN bug-bounty-operator -->' 1 "no duplicate CLAUDE.md block"
[[ "$(grep -c 'unchanged' "$out")" -gt 0 ]] && pass "unchanged files reported, not rewritten" || fail "expected 'unchanged' lines on rerun"

echo
echo "== 5. Operator edits are backed up, not lost =="
printf '\nOPERATOR LOCAL EDIT\n' >> "$TMP_HOME/.config/opencode/agents/recon.md"
if "$REPO_ROOT/install.sh" --home "$TMP_HOME" --platform opencode --force >"$out" 2>&1; then pass "forced reinstall exit 0"; else fail "forced reinstall failed"; fi
found_backup=0
while IFS= read -r b; do grep -qF 'OPERATOR LOCAL EDIT' "$b" 2>/dev/null && found_backup=1; done \
  < <(find "$TMP_HOME/.bug-bounty-operator/backups" -name recon.md -type f 2>/dev/null)
[[ $found_backup -eq 1 ]] && pass "modified file backed up before overwrite" || fail "no backup of the modified agent"
assert_not_contains "$TMP_HOME/.config/opencode/agents/recon.md" 'OPERATOR LOCAL EDIT' "reinstalled file matches the repository"

echo
echo "== 6. Doctor =="
if "$REPO_ROOT/doctor.sh" --home "$TMP_HOME" --no-runtime --scope-tests >"$out" 2>&1; then
  pass "doctor exit 0 on a healthy install ($(grep -o 'PASS=[0-9]*' "$out" | tail -1))"
else
  fail "doctor reported FAIL on a healthy install"; grep '^FAIL' "$out" | sed 's/^/      /'
fi

echo
echo "== 7. Uninstall =="
if "$REPO_ROOT/uninstall.sh" --home "$TMP_HOME" >"$out" 2>&1; then pass "uninstaller exit 0"; else fail "uninstaller failed"; sed 's/^/      /' "$out"; fi
assert_no_file "$TMP_HOME/.config/opencode/agents/bug-bounty-operator.md" "installed opencode agent removed"
assert_no_file "$TMP_HOME/.claude/agents/bug-bounty-operator.md" "installed claude agent removed"
assert_contains "$TMP_HOME/.config/opencode/skills/my-own-skill/SKILL.md" 'must survive' "user skill survived uninstall"
assert_contains "$TMP_HOME/.config/opencode/skills/hunt-sqli/SKILL.md" 'MY EDITED VERSION' "preserved skill survived uninstall"
assert_contains "$TMP_HOME/.config/opencode/AGENTS.md" 'keep-me-please' "user AGENTS.md content survived"
[[ -d "$TMP_HOME/.bug-bounty-operator/backups" ]] && pass "backups kept by default" || fail "backups deleted unexpectedly"
[[ -d "$TMP_HOME/.bug-bounty-operator/core" ]] && pass "shared core kept by default" || fail "shared core deleted unexpectedly"
rm -f "$out"

echo
echo "== 8. Home isolation =="
# Nothing may be written outside the selected HOME, and the installer must refuse
# a workspace that is not inside it.
# Marker-based check: only files changed after this suite reached section 8
# count as leaks, so a real install by the developer minutes earlier cannot
# false-positive here.
marker="/tmp/.bbo-marker.$$"; : > "$marker"
leaked=$(find "$HOME/Documents/hunt/hackerone" "$HOME/Documents/hackerone" -maxdepth 1 \
  \( -name 'CLAUDE.md' -o -name '.mcp.json' -o -name '.github' \) -newer "$marker" 2>/dev/null | head -5)
rm -f "$marker"
if [[ -z "$leaked" ]]; then
  pass "no files leaked into the real workspace"
else
  fail "installer leaked into the real workspace: $leaked"
fi
if "$REPO_ROOT/install.sh" --home "$TMP_HOME" --platform opencode \
     --workspace "$HOME/Documents/hunt/hackerone" --dry-run >/tmp/.bbo-guard.$$ 2>&1; then
  fail "installer accepted a workspace outside the selected home"
else
  pass "installer refuses a workspace outside the selected home"
fi
rm -f /tmp/.bbo-guard.$$

echo
echo "== 9. --no-workspace leaves the workspace untouched =="
WS_HOME="$(mktemp -d "${TMPDIR:-/tmp}/bbo-ws-XXXXXX")"
mkdir -p "$WS_HOME/Documents/hunt/hackerone"
printf '# operator notes\n' > "$WS_HOME/Documents/hunt/hackerone/notes.txt"
WS="$WS_HOME/Documents/hunt/hackerone"
ws_before="$(find "$WS" -type f | sort | xargs md5sum 2>/dev/null | md5sum)"
if "$REPO_ROOT/install.sh" --home "$WS_HOME" --platform opencode --no-workspace >"$WS_HOME/.log" 2>&1; then
  pass "--no-workspace install exit 0"
else
  fail "--no-workspace install failed"; sed 's/^/      /' "$WS_HOME/.log"
fi
ws_after="$(find "$WS" -type f | sort | xargs md5sum 2>/dev/null | md5sum)"
[[ "$ws_before" == "$ws_after" ]] && pass "workspace untouched (no bin/, no _template/, notes intact)" \
  || { fail "workspace was modified despite --no-workspace"; ls -laR "$WS" | sed 's/^/      /' | head -8; }
assert_no_file "$WS/bin" "no workspace bin/ created"
assert_no_file "$WS/_template" "no workspace _template/ created"
assert_file "$WS_HOME/.bug-bounty-operator/core/scripts/scope-check.py" "helper scripts still installed in the shared core"
assert_file "$WS_HOME/.config/opencode/agents/bug-bounty-operator.md" "agents still installed"
rm -rf "$WS_HOME"

echo
printf 'RESULT  passed=%d failed=%d\n' "$PASS_N" "$FAIL_N"
[[ $FAIL_N -eq 0 ]]
