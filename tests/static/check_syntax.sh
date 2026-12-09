#!/usr/bin/env bash
# Static checks: shell syntax, Python syntax, JSON validity, repository layout.
#
# This is the same set of checks CI runs in Job A, so a local run predicts CI
# without needing GitHub. No network access; no third-party tools required.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_N=0; FAIL_N=0
pass() { PASS_N=$((PASS_N+1)); printf 'PASS  %s\n' "$*"; }
fail() { FAIL_N=$((FAIL_N+1)); printf 'FAIL  %s\n' "$*"; }

# Files are enumerated from the working tree, excluding the repository metadata
# and any local backup trees an operator may have left behind.
mapfile -t SHELL_FILES < <(find "$REPO_ROOT" -type f -name '*.sh' \
  -not -path '*/.git/*' -not -path '*/backups/*' | sort)
mapfile -t PY_FILES < <(find "$REPO_ROOT" -type f -name '*.py' \
  -not -path '*/.git/*' -not -path '*/backups/*' | sort)
mapfile -t JSON_FILES < <(find "$REPO_ROOT" -type f -name '*.json' \
  -not -path '*/.git/*' -not -path '*/backups/*' | sort)

echo "== Shell syntax =="
shell_bad=0
for f in "${SHELL_FILES[@]}"; do
  if bash -n "$f"; then
    pass "bash -n $(realpath --relative-to="$REPO_ROOT" "$f")"
  else
    fail "shell syntax error: $(realpath --relative-to="$REPO_ROOT" "$f")"
    shell_bad=1
  fi
done
((shell_bad==0)) && pass "${#SHELL_FILES[@]} shell scripts parse"

echo
echo "== Executable bits =="
for f in install.sh update.sh doctor.sh uninstall.sh tests/run-all.sh \
         tests/static/check_syntax.sh; do
  [[ -x "$REPO_ROOT/$f" ]] && pass "executable: $f" || fail "not executable: $f"
done

echo
echo "== Python syntax =="
py_bad=0
for f in "${PY_FILES[@]}"; do
  rel="$(realpath --relative-to="$REPO_ROOT" "$f")"
  if python3 -I -c 'import ast, sys; ast.parse(open(sys.argv[1], encoding="utf-8").read())' "$f"; then
    pass "python parses: $rel"
  else
    fail "python syntax error: $rel"
    py_bad=1
  fi
done
((py_bad==0)) && pass "${#PY_FILES[@]} Python files parse"

echo
echo "== JSON validity =="
json_bad=0
for f in "${JSON_FILES[@]}"; do
  rel="$(realpath --relative-to="$REPO_ROOT" "$f")"
  if python3 -I -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$f"; then
    pass "valid JSON: $rel"
  else
    fail "invalid JSON: $rel"
    json_bad=1
  fi
done
((json_bad==0)) && pass "${#JSON_FILES[@]} JSON files parse"

echo
echo "== Repository layout =="
required=(
  install.sh update.sh doctor.sh uninstall.sh VERSION LICENSE README.md
  core/bug-bounty/WORKFLOW.md
  core/scripts/scope-check.py
  core/scripts/rate-budget.py
  core/engine/rate_budget.py
  core/bug-bounty/ENGINES.md
  core/workspace-template/README.md
  tests/run-all.sh
  tests/integrity/skills.sha256
  docs/INSTALLATION.md docs/COMPATIBILITY.md
)
layout_bad=0
for rel in "${required[@]}"; do
  if [[ -e "$REPO_ROOT/$rel" ]]; then
    pass "present: $rel"
  else
    fail "missing required path: $rel"
    layout_bad=1
  fi
done

n_agents=$(find "$REPO_ROOT/agents" -name '*.md' | wc -l)
[[ "$n_agents" -eq 8 ]] && pass "8 shared agent definitions" || { fail "expected 8 agents, found $n_agents"; layout_bad=1; }
n_skills=$(find "$REPO_ROOT/core/skills" -mindepth 1 -maxdepth 1 -type d | wc -l)
[[ "$n_skills" -eq 10 ]] && pass "10 preserved skills" || { fail "expected 10 skills, found $n_skills"; layout_bad=1; }
n_classes=$(find "$REPO_ROOT/core/payload-library" -mindepth 1 -maxdepth 1 -type d -not -name 'payload-notes' | wc -l)
[[ "$n_classes" -eq 11 ]] && pass "11 payload classes" || { fail "expected 11 payload classes, found $n_classes"; layout_bad=1; }
((layout_bad==0)) && pass "repository layout is complete"

echo
printf 'RESULT  passed=%d failed=%d\n' "$PASS_N" "$FAIL_N"
[[ $FAIL_N -eq 0 ]]
