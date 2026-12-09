#!/usr/bin/env bash
# Lifecycle contract tests.
#
# Each case exercises one lifecycle operation against a throwaway HOME and asserts
# the contract that the installer documents: workspace mode scaffolds, no-workspace
# mode does not, updates preserve the mode, doctor reads the mode, uninstall
# removes only managed files, edits are never overwritten, legacy manifests
# migrate, adapters do not orphan each other, and the shared core survives.
#
# No case reads or writes the real HOME, the real workspace, or any target.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_N=0; FAIL_N=0
pass() { PASS_N=$((PASS_N+1)); printf 'PASS  %s\n' "$*"; }
fail() { FAIL_N=$((FAIL_N+1)); printf 'FAIL  %s\n' "$*"; }
# assert <exit-code> <description>
assert_ok()   { [[ "$1" -eq 0 ]] && pass "$2" || fail "$2 (exit $1)"; }
assert_file() { [[ -f "$1" ]] && pass "$2" || fail "$2 (missing: $1)"; }
assert_no_file() { [[ ! -e "$1" ]] && pass "$2" || fail "$2 (present: $1)"; }
assert_dir()  { [[ -d "$1" ]] && pass "$2" || fail "$2 (missing directory: $1)"; }
assert_no_dir(){ [[ ! -d "$1" ]] && pass "$2" || fail "$2 (present directory: $1)"; }
assert_grep() { grep -qF -- "$2" "$1" 2>/dev/null && pass "$3" || fail "$3 (expected '$2' in $1)"; }
assert_not_grep() { grep -qF -- "$2" "$1" 2>/dev/null && fail "$3 (found '$2' in $1)" || pass "$3"; }
assert_eq()   { [[ "$2" == "$3" ]] && pass "$1" || fail "$1 (got '$2', expected '$3')"; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/bbo-lc-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
LOG="$WORK/out.log"
new_home() { local h="$WORK/home-$1"; mkdir -p "$h"; printf '%s' "$h"; }

manifest_of() { printf '%s/.bug-bounty-operator/manifest.tsv' "$1"; }
meta_of() { # meta_of <home> <key>
  awk -F'\t' -v key="$2" '$1 == "# bbo_meta" && $2 == key { print $3; exit }' "$(manifest_of "$1")"
}
ws_of() { printf '%s/Documents/hunt/hackerone' "$1"; }

echo "== 1. Normal install creates the workspace as before =="
H="$(new_home normal)"
"$REPO_ROOT/install.sh" --home "$H" --platform all >"$LOG" 2>&1
assert_ok $? "normal install exit 0"
assert_dir "$(ws_of "$H")/_template" "workspace _template created"
assert_dir "$(ws_of "$H")/bin" "workspace bin created"
assert_file "$(ws_of "$H")/CLAUDE.md" "workspace CLAUDE.md created"
assert_file "$(ws_of "$H")/.mcp.json" "workspace .mcp.json created"
assert_file "$(ws_of "$H")/.github/copilot-instructions.md" "workspace Copilot instructions created"
assert_eq "manifest records workspace mode" "$(meta_of "$H" bbo_mode)" "workspace"
assert_grep "$(manifest_of "$H")" "# bbo_meta" "manifest carries a metadata header"
assert_grep "$(manifest_of "$H")" "bbo_version" "manifest records the version"
assert_grep "$(manifest_of "$H")" "installed_at" "manifest records an install timestamp"
assert_grep "$(manifest_of "$H")" "core_dir" "manifest records the shared-core location"
assert_grep "$(manifest_of "$H")" "platforms" "manifest records the adapter set"

echo
echo "== 2. No-workspace install leaves the workspace untouched =="
H="$(new_home nows)"
WS="$(ws_of "$H")"
mkdir -p "$WS"
printf 'sentinel one\n' > "$WS/sentinel.txt"
before="$(find "$WS" -type f | sort | xargs sha256sum | sha256sum)"
"$REPO_ROOT/install.sh" --home "$H" --platform all --no-workspace >"$LOG" 2>&1
assert_ok $? "no-workspace install exit 0"
assert_eq "workspace unchanged" "$(find "$WS" -type f | sort | xargs sha256sum | sha256sum)" "$before"
assert_no_dir "$WS/_template" "no _template created"
assert_no_dir "$WS/bin" "no bin created"
assert_no_file "$WS/CLAUDE.md" "no CLAUDE.md created"
assert_no_file "$WS/.mcp.json" "no .mcp.json created"
assert_no_file "$WS/.github" "no .github created"
assert_eq "manifest records no-workspace mode" "$(meta_of "$H" bbo_mode)" "no-workspace"
assert_file "$H/.bug-bounty-operator/core/scripts/scope-check.py" "helper scripts in the shared core"
assert_file "$H/.config/opencode/agents/bug-bounty-operator.md" "opencode agents still installed"
assert_file "$H/.claude/agents/bug-bounty-operator.md" "claude-code agents still installed"

echo
echo "== 3. Updates preserve the installation mode =="
SRC="$WORK/src"
mkdir -p "$SRC"
tar -C "$REPO_ROOT" --exclude=.git -cf - . | tar -C "$SRC" -xf -
git -C "$SRC" init -q -b main
git -C "$SRC" config user.email "test@example.invalid"
git -C "$SRC" config user.name "test"
git -C "$SRC" add -A >/dev/null 2>&1
git -C "$SRC" commit -qm base >/dev/null 2>&1

HW="$(new_home upd-ws)"
"$SRC/install.sh" --home "$HW" --platform all >"$LOG" 2>&1
"$SRC/update.sh" --home "$HW" --no-pull >"$LOG" 2>&1
assert_ok $? "workspace-mode update exit 0"
assert_grep "$LOG" "installation mode: workspace" "updater reports workspace mode"
assert_eq "workspace mode preserved by update" "$(meta_of "$HW" bbo_mode)" "workspace"
assert_file "$(ws_of "$HW")/_template/README.md" "workspace scaffolding still present after update"

HN="$(new_home upd-nows)"
WSN="$(ws_of "$HN")"
mkdir -p "$WSN"
printf 'sentinel\n' > "$WSN/sentinel.txt"
"$SRC/install.sh" --home "$HN" --platform all --no-workspace >"$LOG" 2>&1
n_before="$(find "$WSN" -type f | sort | xargs sha256sum | sha256sum)"
printf '\nUPSTREAM\n' >> "$SRC/core/bug-bounty/WORKFLOW.md"
git -C "$SRC" commit -qam upstream >/dev/null 2>&1
"$SRC/update.sh" --home "$HN" --no-pull >"$LOG" 2>&1
assert_ok $? "no-workspace update exit 0"
assert_grep "$LOG" "installation mode: no-workspace" "updater reports no-workspace mode"
assert_eq "no-workspace mode preserved by update" "$(meta_of "$HN" bbo_mode)" "no-workspace"
assert_eq "workspace unchanged by no-workspace update" \
  "$(find "$WSN" -type f | sort | xargs sha256sum | sha256sum)" "$n_before"
assert_grep "$HN/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md" "UPSTREAM" "no-workspace update still delivers core changes"

echo
echo "== 4. Doctor understands the mode =="
"$REPO_ROOT/doctor.sh" --home "$HW" --no-runtime >"$LOG" 2>&1
assert_ok $? "doctor exit 0 in workspace mode"
assert_grep "$LOG" "workspace template directory" "doctor checks workspace templates"
assert_grep "$LOG" "helper executable: bin/" "doctor checks workspace helpers"
assert_not_grep "$LOG" "workspace template directory missing" "no template failures in a healthy workspace install"

"$REPO_ROOT/doctor.sh" --home "$HN" --no-runtime >"$LOG" 2>&1
assert_ok $? "doctor exit 0 in no-workspace mode"
assert_grep "$LOG" "mode:      no-workspace" "doctor reports no-workspace mode"
if grep -E '^FAIL.*(bin/|_template)' "$LOG"; then
  fail "doctor reported workspace failures in no-workspace mode"
else
  pass "doctor raised no workspace failures in no-workspace mode"
fi
assert_grep "$LOG" "shared-core helper present" "doctor validates shared-core helpers instead"

# A genuine failure must stay a failure, not be softened by no-workspace mode.
HN_BROKEN="$(new_home nows-broken)"
"$REPO_ROOT/install.sh" --home "$HN_BROKEN" --platform opencode --no-workspace >"$LOG" 2>&1
rm -f "$HN_BROKEN/.bug-bounty-operator/core/scripts/scope-check.py"
"$REPO_ROOT/doctor.sh" --home "$HN_BROKEN" --no-runtime >"$LOG" 2>&1
if [[ $? -ne 0 ]] && grep -q '^FAIL.*core/scripts/scope-check.py' "$LOG"; then
  pass "a missing shared-core helper is still a FAIL in no-workspace mode"
else
  fail "doctor downgraded a genuine missing-helper failure"
fi

echo
echo "== 5. Uninstall removes only managed files =="
HU="$(new_home uninstall)"
WSU="$(ws_of "$HU")"
"$REPO_ROOT/install.sh" --home "$HU" --platform all >"$LOG" 2>&1
mkdir -p "$WSU/acme/scope"
printf 'user data\n' > "$WSU/acme/scope/policy.md"
printf 'my helper\n' > "$WSU/my-own-script.sh"
"$REPO_ROOT/uninstall.sh" --home "$HU" >"$LOG" 2>&1
assert_ok $? "uninstall exit 0"
assert_no_file "$HU/.config/opencode/agents/bug-bounty-operator.md" "installed opencode agent removed"
assert_no_file "$HU/.claude/agents/bug-bounty-operator.md" "installed claude agent removed"
assert_file "$WSU/acme/scope/policy.md" "user file in the workspace preserved"
assert_file "$WSU/my-own-script.sh" "user helper preserved"
assert_file "$WSU/CLAUDE.md" "operator CLAUDE.md preserved (a managed block is noted, not cut)"
assert_dir "$WSU" "workspace directory preserved"
assert_dir "$HU/.bug-bounty-operator/core" "shared core kept by default"
assert_grep "$LOG" "Shared core kept" "uninstall reported the shared core as kept"

echo
echo "== 6. A modified managed file is not overwritten =="
HM="$(new_home modified)"
"$REPO_ROOT/install.sh" --home "$HM" --platform opencode >"$LOG" 2>&1
printf '\nOPERATOR EDIT\n' >> "$HM/.config/opencode/agents/recon.md"
"$REPO_ROOT/install.sh" --home "$HM" --platform opencode --force >"$LOG" 2>&1
assert_ok $? "forced reinstall with a local edit exit 0"
# --force is an explicit request to replace, so the edit is backed up, not kept.
assert_not_grep "$HM/.config/opencode/agents/recon.md" "OPERATOR EDIT" "forced reinstall restored the repository copy"
assert_eq "the replaced edit was backed up" \
  "$(grep -rlF 'OPERATOR EDIT' "$HM/.bug-bounty-operator/backups" 2>/dev/null | wc -l | tr -d ' ')" "1"
# update.sh detects an edit by hash and skips that file instead.
printf '\nSECOND EDIT\n' >> "$HM/.config/opencode/agents/recon.md"
"$SRC/update.sh" --home "$HM" --no-pull >"$LOG" 2>&1
assert_ok $? "update with a hand-edited managed file exit 0"
assert_grep "$HM/.config/opencode/agents/recon.md" "SECOND EDIT" "update preserved the hand-edited file"
assert_grep "$LOG" "you edited" "update reported the skipped edit"

echo
echo "== 7. Old manifests migrate safely or fail explicitly =="
HL="$(new_home legacy)"
"$REPO_ROOT/install.sh" --home "$HL" --platform opencode >"$LOG" 2>&1
# Reproduce a pre-mode manifest: the file entries only, no metadata header.
grep -v '^# bbo_meta' "$(manifest_of "$HL")" > "$WORK/legacy.tsv"
mv "$WORK/legacy.tsv" "$(manifest_of "$HL")"
"$REPO_ROOT/doctor.sh" --home "$HL" --no-runtime >"$LOG" 2>&1
assert_grep "$LOG" "legacy" "doctor flags a legacy manifest as a WARN"
assert_grep "$LOG" "manifest does not record an install mode" "doctor names the missing mode"
"$REPO_ROOT/install.sh" --home "$HL" --platform opencode >"$LOG" 2>&1
assert_ok $? "reinstall over a legacy manifest exit 0"
assert_grep "$LOG" "pre-0.2 format" "installer reported the migration"
assert_eq "legacy manifest migrated to workspace mode" "$(meta_of "$HL" bbo_mode)" "workspace"

# An unrecognised mode must stop, not be reinterpreted.
HN2="$(new_home unknown-mode)"
"$REPO_ROOT/install.sh" --home "$HN2" --platform opencode --no-workspace >"$LOG" 2>&1
sed -i 's/^\(# bbo_meta\tbbo_mode\t\).*/\1purple/' "$(manifest_of "$HN2")"
if "$REPO_ROOT/update.sh" --home "$HN2" --no-pull >"$LOG" 2>&1; then
  fail "updater accepted an unknown manifest mode"
else
  pass "updater refuses an unknown manifest mode"
fi

echo
echo "== 8. Multiple adapters survive a single-adapter reinstall =="
HA="$(new_home adapters)"
"$REPO_ROOT/install.sh" --home "$HA" --platform all >"$LOG" 2>&1
"$REPO_ROOT/install.sh" --home "$HA" --platform opencode >"$LOG" 2>&1
assert_ok $? "single-adapter reinstall exit 0"
assert_grep "$(manifest_of "$HA")" $'claude-code\t' "claude-code entries carried over"
assert_grep "$(manifest_of "$HA")" $'copilot\t' "copilot entries carried over"
assert_file "$HA/.claude/agents/recon.md" "claude-code agent still present"
assert_file "$(ws_of "$HA")/.github/copilot-instructions.md" "copilot instructions still present"
assert_eq "metadata header is not duplicated" "$(grep -c 'bbo_mode' "$(manifest_of "$HA")")" "1"

echo
echo "== 9. Switching modes is refused, not silent =="
HS="$(new_home mode-switch)"
"$REPO_ROOT/install.sh" --home "$HS" --platform opencode --no-workspace >"$LOG" 2>&1
if "$REPO_ROOT/install.sh" --home "$HS" --platform opencode >"$LOG" 2>&1; then
  fail "installer silently switched from no-workspace to workspace mode"
else
  pass "installer refuses to switch modes implicitly"
fi
assert_grep "$LOG" "refusing to switch" "installer explains why the switch was refused"
assert_no_dir "$(ws_of "$HS")/_template" "refused switch created no workspace files"

echo
echo "== 10. Shared core is preserved by default =="
HC="$(new_home core-keep)"
"$REPO_ROOT/install.sh" --home "$HC" --platform opencode >"$LOG" 2>&1
core_sha="$(sha256sum "$HC/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md" | cut -d' ' -f1)"
"$REPO_ROOT/uninstall.sh" --home "$HC" >"$LOG" 2>&1
assert_file "$HC/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md" "shared core survives uninstall"
assert_eq "shared core content unchanged by uninstall" \
  "$(sha256sum "$HC/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md" | cut -d' ' -f1)" "$core_sha"
"$REPO_ROOT/install.sh" --home "$HC" --platform opencode >"$LOG" 2>&1
"$REPO_ROOT/uninstall.sh" --home "$HC" --remove-core >"$LOG" 2>&1
assert_no_dir "$HC/.bug-bounty-operator/core" "--remove-core removes the shared core on request"

echo
printf 'RESULT  passed=%d failed=%d\n' "$PASS_N" "$FAIL_N"
[[ $FAIL_N -eq 0 ]]
