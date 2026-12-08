#!/usr/bin/env bash
# Updater test suite. Uses a throwaway git repository and a throwaway HOME.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PASS_N=0; FAIL_N=0
pass() { PASS_N=$((PASS_N+1)); printf 'PASS  %s\n' "$*"; }
fail() { FAIL_N=$((FAIL_N+1)); printf 'FAIL  %s\n' "$*"; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/bbo-upd-XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

SRC="$WORK/src"       # git checkout the update reads from
TH="$WORK/home"       # fake HOME

echo "== Fixture =="
mkdir -p "$TH"
# Copy the working tree only: the fixture needs its own history, so the real
# repository's .git must not come along (a copied history makes the first commit
# a no-op and the fixture unusable).
mkdir -p "$SRC"
tar -C "$REPO_ROOT" --exclude=.git -cf - . | tar -C "$SRC" -xf -
git -C "$SRC" init -q -b main
git -C "$SRC" config user.email "test@example.invalid"
git -C "$SRC" config user.name "test"
git -C "$SRC" add -A >/dev/null 2>&1
git -C "$SRC" commit -qm "base" >/dev/null 2>&1 \
  && pass "fixture repository created" || fail "could not create fixture repository"

"$SRC/install.sh" --home "$TH" --platform opencode >/dev/null 2>&1 \
  && pass "baseline install" || fail "baseline install failed"

echo
echo "== 1. No installation detected =="
OTHER="$(mktemp -d "${TMPDIR:-/tmp}/bbo-empty-XXXXXX")"
if "$SRC/update.sh" --home "$OTHER" --no-pull >/dev/null 2>&1; then
  fail "updater accepted an uninstalled home"
else
  pass "updater refuses a home with no installation"
fi
rm -rf "$OTHER"

echo
echo "== 2. Dry run is a no-op =="
before="$(md5sum "$TH/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md" | cut -d' ' -f1)"
printf '\nUPDATED-MARKER\n' >> "$SRC/core/bug-bounty/WORKFLOW.md"
git -C "$SRC" commit -qam "update workflow" >/dev/null 2>&1
"$SRC/update.sh" --home "$TH" --no-pull --dry-run >/dev/null 2>&1 \
  && pass "dry run exit 0" || fail "dry run failed"
after="$(md5sum "$TH/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md" | cut -d' ' -f1)"
[[ "$before" == "$after" ]] && pass "dry run did not change installed files" || fail "dry run modified installed files"

echo
echo "== 3. Real update installs the change =="
out="$(mktemp)"
if "$SRC/update.sh" --home "$TH" --no-pull >"$out" 2>&1; then
  pass "update exit 0"
else
  fail "update failed"; sed 's/^/      /' "$out"
fi
if grep -q 'UPDATED-MARKER' "$TH/.bug-bounty-operator/core/bug-bounty/WORKFLOW.md" 2>/dev/null; then
  pass "changed file was updated"
else
  fail "changed file was not updated"
fi
grep -q 'backup written' "$out" && pass "update reported a backup" || fail "no backup reported"
[ -d "$TH/.bug-bounty-operator/backups" ] && pass "backup directory exists" || fail "backup directory missing"
rm -f "$out"

echo
echo "== 4. Operator customisation survives an update =="
printf '\nMY LOCAL NOTE\n' >> "$TH/.config/opencode/AGENTS.md"      # managed block file, user text outside block
printf '\nMY AGENT TWEAK\n' >> "$TH/.config/opencode/agents/recon.md"
"$SRC/update.sh" --home "$TH" --no-pull >/dev/null 2>&1
grep -q 'MY LOCAL NOTE' "$TH/.config/opencode/AGENTS.md" \
  && pass "user text outside the managed block preserved" \
  || fail "user text outside the managed block was lost"
grep -q 'MY AGENT TWEAK' "$TH/.config/opencode/agents/recon.md" \
  && pass "hand-edited agent preserved (update does not overwrite identical content)" \
  || fail "hand-edited agent was silently overwritten"

echo
echo "== 5. Idempotency =="
before="$(find "$TH" -type f -not -path '*/backups/*' | sort | md5sum)"
"$SRC/update.sh" --home "$TH" --no-pull >/dev/null 2>&1
after="$(find "$TH" -type f -not -path '*/backups/*' | sort | md5sum)"
[[ "$before" == "$after" ]] && pass "second update changes nothing" || fail "second update changed the tree"

echo
printf 'RESULT  passed=%d failed=%d\n' "$PASS_N" "$FAIL_N"
[[ $FAIL_N -eq 0 ]]
