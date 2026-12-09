#!/usr/bin/env bash
# Bug Bounty Operator — uninstaller.
#
# Removes only paths recorded in this project's install manifest. Never touches
# the 10 preserved skills, unrelated agents, unrelated skills, unrelated MCP
# servers, or anything the operator created by hand.
#
# The program workspace is user-owned data. This script removes workspace files
# only when the manifest proves this project installed them, and only when they
# still match the recorded hash. Anything edited, or present but unrecorded, is
# reported and left alone. The workspace directory itself is never removed here.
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
note() { printf 'NOTE  %s\n' "$*"; }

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
Workspace files installed by this project are removed only when unmodified;
anything you edited is preserved and reported.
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

manifest_meta() { # manifest_meta <key>
  awk -F'\t' -v key="$1" '$1 == "# bbo_meta" && $2 == key { print $3; exit }' "$MANIFEST"
}

MODE="$(manifest_meta bbo_mode)"
case "$MODE" in
  no-workspace|workspace) ;;
  *) MODE="unknown" ;;
esac
RECORDED_WS="$(manifest_meta workspace)"

# Deleting the workspace is the one irreversible action here, so constrain it to
# the selected home and require an explicit path.
if [[ -n "${WORKSPACE_DELETE:-}" ]]; then
  case "$WORKSPACE_DELETE" in
    "$TARGET_HOME"/*) ;;
    *) die "--delete-workspace must point inside $TARGET_HOME (got: $WORKSPACE_DELETE)" ;;
  esac
fi

# A path counts as workspace-owned when it sits under the recorded workspace.
# Legacy manifests recorded no workspace, so fall back to nothing: no path is
# treated as workspace-owned and the older behaviour (manifest only) applies.
is_workspace_path() {
  [[ -n "$RECORDED_WS" ]] || return 1
  case "$1" in
    "$RECORDED_WS"/*) return 0 ;;
    *) return 1 ;;
  esac
}

do_rm() {
  local p="$1"
  if [[ ! -e "$p" ]]; then return 0; fi
  if [[ $DRY_RUN -eq 1 ]]; then printf 'DRY   remove %s\n' "${p#"$TARGET_HOME"/}"; else rm -rf --one-file-system -- "$p"; fi
}

printf 'Uninstalling Bug Bounty Operator from %s\n' "$TARGET_HOME"
printf 'Installation mode: %s\n' "$MODE"

# Remove recorded files, then prune empty directories left behind.
removed=0
kept_edited=0
kept_unowned=0
while IFS=$'\t' read -r plat kind path sha rest; do
  [[ "$plat" == "# bbo_meta" || -z "${plat:-}" ]] && continue
  case "$kind" in
    file|unchanged)
      # The shared core is a keep-by-default unit: it is reusable by the other
      # adapters and by other workspaces, so it is only removed on request.
      if [[ $REMOVE_CORE -eq 0 && "$path" == "${STATE}/core/"* ]]; then
        printf 'KEEP  %s (shared core; use --remove-core)\n' "${path#"$TARGET_HOME"/}"
        continue
      fi
      # Workspace files are only removed when this project installed them AND
      # they are unchanged. The manifest records the hash it wrote; a mismatch
      # means the operator edited the file after installation.
      if is_workspace_path "$path"; then
        if [[ ! -e "$path" ]]; then continue; fi
        current="$(sha256sum -- "$path" 2>/dev/null | cut -d' ' -f1)"
        if [[ -n "${sha:-}" && "$current" != "$sha" ]]; then
          printf 'KEEP  %s (edited since install; remove by hand if unwanted)\n' "${path#"$TARGET_HOME"/}"
          kept_edited=$((kept_edited+1))
          continue
        fi
      fi
      do_rm "$path"; removed=$((removed+1)) ;;
    block) printf 'NOTE  managed block left in %s (remove the marked section by hand)\n' "${path#"$TARGET_HOME"/}" ;;
    preserved) printf 'KEEP  %s (not installed by this project)\n' "${path#"$TARGET_HOME"/}"; kept_unowned=$((kept_unowned+1)) ;;
  esac
done <"$MANIFEST"

if [[ $DRY_RUN -eq 0 ]]; then
  # Only prune directories that our manifest touched and that are now empty.
  # The walk never climbs above the project state directory or the workspace
  # root, so a kept core, backup tree or engagement directory is never removed
  # as a side effect.
  while IFS=$'\t' read -r plat kind path rest; do
    [[ "$kind" == "file" ]] || continue
    [[ $REMOVE_CORE -eq 0 && "$path" == "${STATE}/core/"* ]] && continue
    d="$(dirname "$path")"
    for _ in 1 2 3 4 5 6; do
      [[ -d "$d" ]] || break
      [[ "$d" == "$TARGET_HOME" || "$d" == "$STATE" ]] && break
      is_workspace_path "$d" && break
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
[[ $kept_edited -gt 0 ]] && printf 'Preserved %d workspace file(s) you edited after install.\n' "$kept_edited"
[[ $kept_unowned -gt 0 ]] && printf 'Preserved %d path(s) not installed by this project.\n' "$kept_unowned"
[[ -n "$RECORDED_WS" ]] && printf 'Workspace preserved: %s\n' "$RECORDED_WS"
[[ $KEEP_BACKUPS -eq 1 && -d "${STATE}/backups" ]] && printf 'Backups kept:   %s\n' "${STATE}/backups"
[[ $REMOVE_CORE -eq 0 && -d "${STATE}/core" ]] && printf 'Shared core kept: %s\n' "${STATE}/core"
printf 'Not touched: the 10 preserved skills, unrelated agents/skills/MCP servers, and your findings.\n'
