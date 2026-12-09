#!/usr/bin/env bash
# Bug Bounty Operator — updater.
#
# Pulls the repository, then reinstalls only components whose content changed.
# User customizations are preserved: anything this project did not install, and
# the 10 preserved skills, are never overwritten.
#
# The installation mode (workspace or no-workspace) is read from the manifest and
# passed back to the installer, so an update never creates workspace files in a
# no-workspace installation and never drops workspace mode from a normal one.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT
TARGET_HOME="${HOME}"
DRY_RUN=0
PLATFORMS=""

pass() { printf 'PASS  %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
die()  { printf 'FAIL  %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: ./update.sh [--platform LIST] [--home PATH] [--dry-run] [--no-pull]

  --platform LIST  Reinstall only these adapters (opencode|claude-code|copilot|all)
  --home PATH      Update a different HOME (for testing)
  --dry-run        Report what would change
  --no-pull        Skip `git pull` and reuse the current checkout

The workspace/no-workspace mode is preserved automatically from the manifest.
Changing modes is not an update: run ./uninstall.sh, then ./install.sh with the
mode you want.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --platform) PLATFORMS="${2:-}"; shift 2 ;;
    --home)     TARGET_HOME="${2:-}"; shift 2 ;;
    --dry-run)  DRY_RUN=1; shift ;;
    --no-pull)  NO_PULL=1; shift ;;
    -h|--help)  usage; exit 0 ;;
    *)          usage >&2; die "unknown argument: $1" ;;
  esac
done
NO_PULL="${NO_PULL:-0}"

STATE="${TARGET_HOME}/.bug-bounty-operator"
MANIFEST="${STATE}/manifest.tsv"
[[ -f "$MANIFEST" ]] || die "no installation found at ${STATE} (run ./install.sh first)"

manifest_meta() { # manifest_meta <key>
  awk -F'\t' -v key="$1" '$1 == "# bbo_meta" && $2 == key { print $3; exit }' "$MANIFEST"
}

# --------------------------------------------------------------- detect mode
# An empty value means the manifest predates mode recording. At that time
# workspace mode was the only mode, and install.sh migrates the header, so the
# safe reading is "workspace".
MODE="$(manifest_meta bbo_mode)"
MODE_ARGS=()
case "$MODE" in
  no-workspace)
    MODE_ARGS=(--no-workspace)
    pass "installation mode: no-workspace (workspace will stay untouched)" ;;
  workspace|"")
    [[ -z "$MODE" ]] && warn "manifest has no recorded mode (pre-0.2); assuming workspace mode"
    pass "installation mode: workspace" ;;
  *)
    die "manifest records unknown mode '$MODE'; refusing to guess. Run ./uninstall.sh and reinstall." ;;
esac

# ------------------------------------------------------- detect what is installed
installed_platforms() {
  cut -f1 "$MANIFEST" | grep -v -e '^core$' -e '^# bbo_meta$' | sort -u | tr '\n' ' '
}
if [[ -z "$PLATFORMS" ]]; then
  PLATFORMS="$(installed_platforms | tr -d ' ')"
  PLATFORMS="${PLATFORMS%,}"
  pass "detected installed adapters: ${PLATFORMS:-none}"
fi

# --------------------------------------------------------------- repository sync
if [[ $NO_PULL -eq 0 ]]; then
  if git -C "$REPO_ROOT" rev-parse --git-dir >/dev/null 2>&1; then
    before="$(git -C "$REPO_ROOT" rev-parse HEAD)"
    if [[ $DRY_RUN -eq 1 ]]; then
      git -C "$REPO_ROOT" fetch --quiet origin || die "git fetch failed; resolve authentication first"
      warn "dry: would fast-forward $(git -C "$REPO_ROOT" rev-parse --abbrev-ref HEAD) to origin"
    else
      git -C "$REPO_ROOT" fetch --quiet origin || die "git fetch failed; resolve authentication first"
      if ! git -C "$REPO_ROOT" merge --ff-only --quiet '@{upstream}' 2>/dev/null; then
        die "cannot fast-forward: local changes or diverged history. Commit/stash your edits, then re-run."
      fi
      after="$(git -C "$REPO_ROOT" rev-parse HEAD)"
      [[ "$before" == "$after" ]] && pass "already up to date (${after:0:8})" || pass "updated ${before:0:8} -> ${after:0:8}"
    fi
  else
    warn "not a git checkout; skipping pull"
  fi
else
  pass "pull skipped (--no-pull)"
fi

# --------------------------------------------- back up before reinstalling files
STAMP="$(date +%Y%m%dT%H%M%S)"
BACKUP="${TARGET_HOME}/.bug-bounty-operator/backups/${STAMP}-update"
if [[ $DRY_RUN -eq 0 ]]; then
  mkdir -p "$BACKUP"
  while IFS=$'\t' read -r plat kind path; do
    [[ "$kind" == "file" || "$kind" == "block" ]] || continue
    [[ -e "$path" ]] || continue
    mkdir -p "$BACKUP$(dirname "${path#"$TARGET_HOME"}")"
    cp -a "$path" "$BACKUP${path#"$TARGET_HOME"}" 2>/dev/null || true
  done <"$MANIFEST"
  pass "backup written to ${BACKUP#"$TARGET_HOME"/}"
fi
# ------------------------------------------------------------------- reinstall
# Detect hand-edited files before touching anything: a file whose current content
# differs from the hash recorded at install time was changed by the operator, not
# by an upstream release. Those are passed to the installer as --skip so an
# update never silently discards the operator's work.
skip_args=()
edited=0
while IFS=$'\t' read -r plat kind path recorded rest; do
  # local-edit means the operator already owns this file; keep honouring it on
  # every later update instead of only the one that first detected the edit.
  case "$kind" in file|block|local-edit|unchanged) ;; *) continue ;; esac
  [[ -e "$path" ]] || continue
  current="$(sha256sum -- "$path" | cut -d' ' -f1)"
  if [[ -n "${recorded:-}" && "$current" != "$recorded" ]]; then
    skip_args+=(--skip "$path")
    warn "you edited: ${path#"$TARGET_HOME"/} (kept; not overwritten)"
    edited=$((edited+1))
  fi
done <"$MANIFEST"
[[ $edited -eq 0 ]] && pass "no hand-edited files detected"

args=(--home "$TARGET_HOME" --platform "$PLATFORMS")
[[ $DRY_RUN -eq 1 ]] && args+=(--dry-run)
# Preserve the installation mode: a no-workspace install must stay no-workspace.
((${#MODE_ARGS[@]})) && args+=("${MODE_ARGS[@]}")
((${#skip_args[@]})) && args+=("${skip_args[@]}")
"$REPO_ROOT/install.sh" "${args[@]}"

# ------------------------------------------------------------- conflict reporting
if [[ $DRY_RUN -eq 0 ]]; then
  printf '\n== Local modifications not overwritten ==\n'
  changed=$edited
  while IFS=$'\t' read -r plat kind path recorded rest; do
    [[ "$kind" == "file" || "$kind" == "block" ]] || continue
    rel="${path#"$TARGET_HOME"/}"
    src=""
    case "$rel" in
      .bug-bounty-operator/core/*) src="$REPO_ROOT/core/${rel#.bug-bounty-operator/core/}" ;;
      .config/opencode/agents/*)   src="$REPO_ROOT/agents/$(basename "$path")" ;;
    esac
    [[ -n "$src" && -e "$src" && -e "$path" ]] || continue
    if ! cmp -s "$src" "$path"; then
      warn "differs from repository copy: $rel (yours is kept; see the backup above)"
      changed=$((changed+1))
    fi
  done <"$MANIFEST"
  [[ $changed -eq 0 ]] && pass "no conflicts"
  printf '\nRollback: cp -a %s/. ~/  (from a safe shell)\n' "$BACKUP"
fi
