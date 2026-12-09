#!/usr/bin/env bash
# Run every test suite. Nothing here touches a real target or the real HOME.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FAILED=()

run() { # run <label> <command...>
  local label="$1"; shift
  printf '\n===== %s =====\n' "$label"
  if "$@"; then
    printf 'OK    %s\n' "$label"
  else
    printf 'FAILED %s\n' "$label"
    FAILED+=("$label")
  fi
}

run "shared engines"      python3 -I "$REPO_ROOT/tests/engine/test_engines.py"
run "scope enforcement"   python3 -I "$REPO_ROOT/tests/scope/test_scope.py"
run "hackerone api"       python3 -I "$REPO_ROOT/tests/hackerone/test_hackerone_api.py"
run "direct target"       python3 -I "$REPO_ROOT/tests/target/test_direct_target.py"
run "integration"         python3 -I "$REPO_ROOT/tests/integration/test_workflow.py"
run "docs and CI"         python3 -I "$REPO_ROOT/tests/integration/test_docs.py"
run "adapters"            bash "$REPO_ROOT/tests/adapters/test_adapters.sh"
run "installer"           bash "$REPO_ROOT/tests/installer/test_installer.sh"
run "updater"             bash "$REPO_ROOT/tests/installer/test_updater.sh"
run "lifecycle"           bash "$REPO_ROOT/tests/lifecycle/test_lifecycle.sh"
run "workspace isolation" bash "$REPO_ROOT/tests/lifecycle/test_workspace_isolation.sh"
run "secret scanner"      python3 -I "$REPO_ROOT/tests/security/test_secrets.py"
run "syntax"              bash "$REPO_ROOT/tests/static/check_syntax.sh"

printf '\n=================================\n'
if ((${#FAILED[@]})); then
  printf 'SUITES FAILED: %s\n' "${FAILED[*]}"
  exit 1
fi
printf 'ALL SUITES PASSED\n'
