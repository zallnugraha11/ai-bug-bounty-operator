#!/usr/bin/env bash
# Workspace isolation test for --no-workspace.
#
# Every lifecycle operation (install, update, doctor, uninstall) is run against a
# throwaway HOME whose workspace holds sentinel files. The sentinels must survive
# byte-for-byte, no workspace file may appear or disappear, and the shared core
# must stay functional throughout. The real HOME and the real workspace are never
# read or written here.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_N=0; FAIL_N=0
pass() { PASS_N=$((PASS_N+1)); printf 'PASS  %s\n' "$*"; }
fail() { FAIL_N=$((FAIL_N+1)); printf 'FAIL  %s\n' "$*"; }
die()  { fail "$*"; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/bbo-iso-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

SRC="$WORK/src"        # a private git checkout the updater can pull from
TH="$WORK/home"        # throwaway HOME
WS="$TH/Documents/hunt/hackerone"
LOG="$WORK/out.log"

echo "== Fixture: private checkout + sentinel workspace =="
mkdir -p "$SRC"
tar -C "$REPO_ROOT" --exclude=.git -cf - . | tar -C "$SRC" -xf -
git -C "$SRC" init -q -b main
git -C "$SRC" config user.email "test@example.invalid"
git -C "$SRC" config user.name "test"
git -C "$SRC" add -A >/dev/null 2>&1
git -C "$SRC" commit -qm "base" >/dev/null 2>&1 || die "could not create fixture repository"

mkdir -p "$WS/acme/program/scope" "$WS/acme/program/recon" "$WS/acme/program/findings" \
         "$WS/.github" "$WS/bin"
printf 'scope policy — operator owned\n'    > "$WS/acme/program/scope/policy.md"
printf 'RAW RECON OUTPUT\n'                 > "$WS/acme/program/recon/subdomains.txt"
printf '{"findings":[]}\n'                  > "$WS/acme/program/findings/index.json"
printf '# my own notes\n'                   > "$WS/NOTES.md"
printf 'operator-owned helper\n'            > "$WS/bin/my-helper.sh"
printf 'REPO LEVEL INSTRUCTIONS\n'          > "$WS/.github/copilot-instructions.md"
chmod +x "$WS/bin/my-helper.sh"

snapshot() { # hash every file's path and content under the workspace
  find "$WS" -type f -print0 | sort -z | xargs -0 sha256sum | sed "s#$WS/##" | sha256sum | cut -d' ' -f1
}
listing() { find "$WS" -type f | sed "s#$WS/##" | sort; }

BEFORE_SNAP="$(snapshot)"
BEFORE_LIST="$(listing)"
BEFORE_COUNT="$(printf '%s\n' "$BEFORE_LIST" | wc -l)"
pass "workspace seeded with $BEFORE_COUNT sentinel files"

echo
echo "== 1. install --no-workspace --platform all =="
if "$SRC/install.sh" --home "$TH" --platform all --no-workspace >"$LOG" 2>&1; then
  pass "install exit 0"
else
  fail "install failed"; sed 's/^/      /' "$LOG" | head -30
fi
grep -q '^mode:      no-workspace' "$LOG" && pass "installer reported no-workspace mode" \
  || fail "installer did not report no-workspace mode"
[[ "$(snapshot)" == "$BEFORE_SNAP" ]] && pass "sentinel contents unchanged after install" \
  || fail "install modified the sentinel workspace"
[[ "$(listing)" == "$BEFORE_LIST" ]] && pass "no files added or removed after install" \
  || { fail "workspace file set changed after install"; diff <(printf '%s\n' "$BEFORE_LIST") <(listing) | sed 's/^/      /'; }
MANIFEST="$TH/.bug-bounty-operator/manifest.tsv"
[[ -f "$MANIFEST" ]] && pass "manifest written" || fail "no manifest written"
grep -q $'bbo_mode\tno-workspace' "$MANIFEST" && pass "manifest records no-workspace mode" \
  || fail "manifest does not record no-workspace mode"
# No manifest entry may point into the workspace: that would make uninstall a
# user-data deletion path.
if awk -F'\t' -v ws="$WS" '$1 != "# bbo_meta" && index($3, ws "/") == 1 { found=1 } END { exit !found }' "$MANIFEST"; then
  fail "manifest records workspace paths despite --no-workspace"
else
  pass "manifest records no workspace paths"
fi
for helper in scope-check.py new-program.sh cvss.py; do
  [[ -f "$TH/.bug-bounty-operator/core/scripts/$helper" ]] && pass "shared-core helper present: $helper" \
    || fail "shared-core helper missing: $helper"
done

echo
echo "== 2. update --no-pull preserves no-workspace mode =="
printf '\nUPSTREAM CHANGE\n' >> "$SRC/core/bug-bounty/WORKFLOW.md"
git -C "$SRC" commit -qam "upstream change" >/dev/null 2>&1
if "$SRC/update.sh" --home "$TH" --no-pull >"$LOG" 2>&1; then
  pass "update exit 0"
else
  fail "update failed"; sed 's/^/      /' "$LOG" | head -30
fi
grep -q 'installation mode: no-workspace' "$LOG" && pass "updater detected no-workspace mode" \
  || fail "updater did not detect no-workspace mode"
grep -q 'UPSTREAM CHANGE' "$TH/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md" \
  && pass "upstream change delivered to the shared core" \
  || fail "shared-core update did not land"
[[ "$(snapshot)" == "$BEFORE_SNAP" ]] && pass "sentinel contents unchanged after update" \
  || fail "update modified the sentinel workspace"
[[ "$(listing)" == "$BEFORE_LIST" ]] && pass "no files added or removed after update" \
  || { fail "workspace file set changed after update"; diff <(printf '%s\n' "$BEFORE_LIST") <(listing) | sed 's/^/      /'; }
grep -q $'bbo_mode\tno-workspace' "$MANIFEST" && pass "mode still recorded after update" \
  || fail "update lost the no-workspace mode"

echo
echo "== 3. doctor reports no false workspace failures =="
if "$SRC/doctor.sh" --home "$TH" --no-runtime >"$LOG" 2>&1; then
  pass "doctor exit 0 on a healthy no-workspace install"
else
  fail "doctor reported FAIL on a healthy no-workspace install"; grep '^FAIL' "$LOG" | sed 's/^/      /'
fi
grep -qi 'mode:.*no-workspace' "$LOG" && pass "doctor reported no-workspace mode" \
  || fail "doctor did not report no-workspace mode"
if grep -E '^FAIL.*(_template|bin/)' "$LOG"; then
  fail "doctor reported workspace scaffolding failures in no-workspace mode"
else
  pass "doctor raised no workspace scaffolding failures"
fi
grep -q 'helper scripts reachable from the shared core' "$LOG" && pass "doctor validated shared-core helpers" \
  || fail "doctor did not validate shared-core helpers"
[[ "$(snapshot)" == "$BEFORE_SNAP" ]] && pass "doctor changed nothing" || fail "doctor modified the workspace"

echo
echo "== 4. uninstall leaves the workspace untouched =="
if "$SRC/uninstall.sh" --home "$TH" >"$LOG" 2>&1; then
  pass "uninstall exit 0"
else
  fail "uninstall failed"; sed 's/^/      /' "$LOG" | head -30
fi
[[ "$(snapshot)" == "$BEFORE_SNAP" ]] && pass "sentinel contents unchanged after uninstall" \
  || fail "uninstall modified the sentinel workspace"
[[ "$(listing)" == "$BEFORE_LIST" ]] && pass "no files added or removed after uninstall" \
  || { fail "workspace file set changed after uninstall"; diff <(printf '%s\n' "$BEFORE_LIST") <(listing) | sed 's/^/      /'; }
[[ -d "$WS/acme/program" ]] && pass "engagement directory preserved" || fail "engagement directory removed"
[[ -d "$TH/.bug-bounty-operator/core" ]] && pass "shared core kept by default" || fail "shared core removed unexpectedly"

echo
echo "== 5. Shared core still functional after uninstall =="
PROG="$WORK/probe"
mkdir -p "$PROG/scope"
printf 'example.test\n' > "$PROG/scope/in-scope.txt"
if python3 -I "$TH/.bug-bounty-operator/core/scripts/scope-check.py" "$PROG" "https://example.test/" --json >/dev/null 2>&1; then
  pass "scope gate still runs from the kept shared core"
else
  fail "scope gate no longer works from the kept shared core"
fi

echo
echo "== 6. Dry-run install never touches the workspace either =="
rm -rf "$TH/.bug-bounty-operator"
"$SRC/install.sh" --home "$TH" --platform all --no-workspace --dry-run >"$LOG" 2>&1 || true
[[ "$(snapshot)" == "$BEFORE_SNAP" ]] && pass "dry-run no-workspace install changed nothing" \
  || fail "dry-run no-workspace install modified the workspace"

echo
printf 'RESULT  passed=%d failed=%d\n' "$PASS_N" "$FAIL_N"
[[ $FAIL_N -eq 0 ]]
