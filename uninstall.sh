#!/usr/bin/env bash
# Bug Bounty Operator — uninstaller.
#
# Removes only paths recorded in this project's install manifest. Never touches
# the 10 preserved skills, unrelated agents, unrelated skills, unrelated MCP
# servers, or anything the operator created by hand.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_HOME="${HOME}"
DRY_RUN=0
KEEP_BACKUPS=1
KEEP_WORKSPACE=1
REMOVE_CORE=0

pass() { printf 'PASS  %s\n' "$*"; }
warn() { printf 'WARN  %s\n' "$*"; }
die()  { printf 'FAIL  %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage: ./uninstall.sh [--home PATH] [--dry-run] [--purge-backups] [--remove-core]
                      [--delete-workspace PATH]

  --home PATH         Uninstall from a different HOME (for testing)
  --dry-run           List what would be removed
  --purge-backups     Also delete ~/.bug-bounty-operator/backups (irreversible)
  --remove-core       Also delete the shared core in ~/.bug-bounty-operator/core
  --delete-workspace P Remove the program workspace root as well

Kept by default: backups, the shared core, your workspace and all findings.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --home)    TARGET_HOME="${2:-}"; shift 2 ;;
    --dry-run) DRY_RUN=1; shift ;;
    --purge-backups) KEEP_BACKUPS=0; shift ;;
    --remove-core)   REMOVE_CORE=1; shift ;;
    --keep-core)     REMOVE_CORE=0; shift ;;
    --delete-workspace) WORKSPACE_DELETE="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *)         usage >&2; die "unknown argument: $1" ;;
  esac
done

STATE="${TARGET_HOME}/.bug-bounty-operator"
MANIFEST="${STATE}/manifest.tsv"
[[ -f "$MANIFEST" ]] || die "no install manifest at $MANIFEST; nothing managed by this project was found"

# Deleting the workspace is the one irreversible action here, so constrain it to
# the selected home and require an explicit path.
if [[ -n "${WORKSPACE_DELETE:-}" ]]; then
  case "$WORKSPACE_DELETE" in
    "$TARGET_HOME"/*) ;;
    *) die "--delete-workspace must point inside $TARGET_HOME (got: $WORKSPACE_DELETE)" ;;
  esac
fi

do_rm() {
  local p="$1"
  if [[ ! -e "$p" ]]; then return 0; fi
  if [[ $DRY_RUN -eq 1 ]]; then printf 'DRY   remove %s\n' "${p#"$TARGET_HOME"/}"; else rm -rf --one-file-system -- "$p"; fi
}

printf 'Uninstalling Bug Bounty Operator from %s\n' "$TARGET_HOME"

# Remove recorded files, then prune empty directories left behind.
removed=0
while IFS=$'\t' read -r plat kind path rest; do
  case "$kind" in
    file|unchanged)
      # The shared core is a keep-by-default unit: it is reusable by the other
      # adapters and by other workspaces, so it is only removed on request.
      if [[ $REMOVE_CORE -eq 0 && "$path" == "${STATE}/core/"* ]]; then
        printf 'KEEP  %s (shared core; use --remove-core)\n' "${path#"$TARGET_HOME"/}"
        continue
      fi
      do_rm "$path"; removed=$((removed+1)) ;;
    block) printf 'NOTE  managed block left in %s (remove the marked section by hand)\n' "${path#"$TARGET_HOME"/}" ;;
    preserved) printf 'KEEP  %s (not installed by this project)\n' "${path#"$TARGET_HOME"/}" ;;
  esac
done <"$MANIFEST"

if [[ $DRY_RUN -eq 0 ]]; then
  # Only prune directories that our manifest touched and that are now empty.
  # The walk never climbs above the project state directory, so a kept core or
  # backup tree can never be removed as a side effect.
  while IFS=$'\t' read -r plat kind path rest; do
    [[ "$kind" == "file" ]] || continue
    [[ $REMOVE_CORE -eq 0 && "$path" == "${STATE}/core/"* ]] && continue
    d="$(dirname "$path")"
    for _ in 1 2 3 4 5 6; do
      [[ -d "$d" ]] || break
      [[ "$d" == "$TARGET_HOME" || "$d" == "$STATE" ]] && break
      [[ -z "$(ls -A "$d" 2>/dev/null)" ]] || break
      rmdir "$d" 2>/dev/null || break
      d="$(dirname "$d")"
    done
  done <"$MANIFEST"
fi

[[ $REMOVE_CORE -eq 1 ]] && do_rm "${STATE}/core"
[[ $KEEP_BACKUPS -eq 0 ]] && do_rm "${STATE}/backups"
[[ -n "${WORKSPACE_DELETE:-}" ]] && do_rm "$WORKSPACE_DELETE"

if [[ $DRY_RUN -eq 0 ]]; then do_rm "$MANIFEST"; fi

printf '\n%s %d recorded files.\n' "$([[ $DRY_RUN -eq 1 ]] && echo 'Would remove' || echo 'Removed')" "$removed"
[[ $KEEP_BACKUPS -eq 1 && -d "${STATE}/backups" ]] && printf 'Backups kept:   %s\n' "${STATE}/backups"
[[ $REMOVE_CORE -eq 0 && -d "${STATE}/core" ]] && printf 'Shared core kept: %s\n' "${STATE}/core"
printf 'Not touched: the 10 preserved skills, unrelated agents/skills/MCP servers, and your findings.\n'
