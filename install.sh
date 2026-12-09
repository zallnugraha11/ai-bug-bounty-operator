#!/usr/bin/env bash
# Bug Bounty Operator — unified installer.
#
# Installs the shared core once, then one adapter per selected AI terminal.
# Additive and backward compatible: existing configs are backed up before any
# change, and files that this project does not own are never deleted.
#
# Usage:
#   ./install.sh [--platform opencode|claude-code|copilot|all] [--workspace PATH]
#                [--home PATH] [--dry-run] [--force] [--no-hexstrike] [--install-deps]
#                [--no-workspace]
#
# Installation mode is part of the install contract. It is recorded in the
# manifest header (see write_meta) so update.sh, doctor.sh and uninstall.sh can
# tell a workspace install from a no-workspace install without guessing.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT
readonly VERSION="$(cat "$REPO_ROOT/VERSION" 2>/dev/null || echo "0.0.0")"
readonly BEGIN_MARK="<!-- BEGIN bug-bounty-operator -->"
readonly END_MARK="<!-- END bug-bounty-operator -->"

TARGET_HOME="${HOME}"
WORKSPACE=""
WORKSPACE_EXPLICIT=0
PLATFORMS=""
DRY_RUN=0
FORCE=0
HEXSTRIKE=1
INSTALL_DEPS=0

PASS_N=0; WARN_N=0; FAIL_N=0
pass() { PASS_N=$((PASS_N+1)); printf 'PASS  %s\n' "$*"; }
warn() { WARN_N=$((WARN_N+1)); printf 'WARN  %s\n' "$*"; }
fail() { FAIL_N=$((FAIL_N+1)); printf 'FAIL  %s\n' "$*"; }
die()  { FAIL_N=$((FAIL_N+1)); printf 'FAIL  %s\n' "$*" >&2; exit 1; }

# Print the active install mode, for the header and for tests to assert against.
mode_label() { if [[ $NO_WORKSPACE -eq 1 ]]; then printf 'no-workspace'; else printf 'workspace'; fi; }

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

  --platform LIST   opencode | claude-code | copilot | all   (default: prompt)
  --workspace PATH  Program workspace root (default: ~/Documents/hackerone)
  --home PATH       Install into this HOME instead of $HOME (for testing)
  --dry-run         Print actions, change nothing
  --force           Reinstall files even when content is unchanged
  --no-hexstrike    Do not reference the HexStrike MCP server
  --install-deps    Attempt to install missing system dependencies (opt-in)
  --skip PATH       Do not overwrite PATH (repeatable; used by update.sh to keep
                    files the operator edited by hand)
  --no-workspace    Install in no-workspace mode: leave the program workspace
                    completely untouched. No bin/, no _template/, no CLAUDE.md,
                    no .mcp.json, no .github/ is created, read or modified. The
                    helper scripts are still installed in the shared core, so the
                    workflow can call them from
                    ~/.bug-bounty-operator/core/scripts/ instead. The mode is
                    recorded in the manifest and preserved by update.sh; to change
                    modes, run ./uninstall.sh first.
  -h, --help        Show this help
EOF
}

SKIP_LIST=()
NO_WORKSPACE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --platform)  PLATFORMS="${2:-}"; shift 2 ;;
    --workspace) WORKSPACE="${2:-}"; WORKSPACE_EXPLICIT=1; shift 2 ;;
    --home)      TARGET_HOME="${2:-}"; shift 2 ;;
    --dry-run)   DRY_RUN=1; shift ;;
    --force)     FORCE=1; shift ;;
    --no-hexstrike) HEXSTRIKE=0; shift ;;
    --install-deps) INSTALL_DEPS=1; shift ;;
    --skip)      SKIP_LIST+=("${2:-}"); shift 2 ;;
    --no-workspace) NO_WORKSPACE=1; shift ;;
    -h|--help)   usage; exit 0 ;;
    *)           usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ -d "$TARGET_HOME" ]] || die "HOME does not exist: $TARGET_HOME"
TARGET_HOME="$(cd "$TARGET_HOME" && pwd)"
# The workspace must follow --home, otherwise a test or relocated install writes
# into the operator's real engagement directory. The default is deliberately
# neutral (~/Documents/hackerone): this project is public, so the default must
# never assume a maintainer's personal folder layout (the historical
# ~/Documents/hunt/hackerone). Existing installs keep their recorded workspace
# from the manifest via update.sh; override anytime with --workspace.
[[ $WORKSPACE_EXPLICIT -eq 0 ]] && WORKSPACE="${TARGET_HOME}/Documents/hackerone"
[[ "$WORKSPACE" == /* ]] || WORKSPACE="${TARGET_HOME}/${WORKSPACE}"
# Refuse to touch a workspace outside the selected home: that is almost always a
# mistake, and it can delete engagement data on uninstall.
case "$WORKSPACE" in
  "$TARGET_HOME"|"$TARGET_HOME"/*) ;;
  *) die "workspace '$WORKSPACE' is outside home '$TARGET_HOME'; refusing to continue" ;;
esac
STATE_DIR="${TARGET_HOME}/.bug-bounty-operator"
MANIFEST="${STATE_DIR}/manifest.tsv"
BACKUP_ROOT="${STATE_DIR}/backups"
run() {
  if [[ $DRY_RUN -eq 1 ]]; then printf 'DRY   %s\n' "$*"; else "$@"; fi
}

# ---------------------------------------------------------------- dependencies
check_dependencies() {
  local missing=() t
  for t in bash python3 jq git curl sha256sum; do
    command -v "$t" >/dev/null 2>&1 || missing+=("$t")
  done
  if ((${#missing[@]})); then
    if [[ $INSTALL_DEPS -eq 1 ]] && command -v apt-get >/dev/null 2>&1; then
      run sudo apt-get install -y "${missing[@]}" >/dev/null 2>&1 \
        && pass "installed missing dependencies: ${missing[*]}" \
        || fail "could not install: ${missing[*]}"
    else
      die "missing required dependencies: ${missing[*]} (re-run with --install-deps)"
    fi
  else
    pass "required dependencies present (bash, python3, jq, git, curl)"
  fi

  # Optional recon tooling: reported, never auto-installed (large + licensed).
  local opt_missing=() opt_present=()
  for t in subfinder httpx nuclei ffuf sqlmap nmap katana amass dalfox feroxbuster arjun gau; do
    if command -v "$t" >/dev/null 2>&1; then opt_present+=("$t"); else opt_missing+=("$t"); fi
  done
  pass "recon tooling present: ${opt_present[*]:-none}"
  ((${#opt_missing[@]})) && warn "optional recon tooling missing: ${opt_missing[*]} (fallbacks documented in docs/ARCHITECTURE.md)"
  return 0
}

detect_terminals() {
  local found=()
  command -v opencode >/dev/null 2>&1 && found+=("opencode")
  command -v claude   >/dev/null 2>&1 && found+=("claude-code")
  command -v code     >/dev/null 2>&1 && found+=("copilot")
  printf '%s' "${found[*]:-}"
}

# ------------------------------------------------------------------ primitives
backup_path() {
  local path="$1"
  [[ -e "$path" ]] || return 0
  local stamp; stamp="$(date +%Y%m%dT%H%M%S)"
  local rel; rel="${path#"$TARGET_HOME"/}"
  local dest="${BACKUP_ROOT}/${stamp}/${rel}"
  run mkdir -p "$(dirname "$dest")"
  run cp -a "$path" "$dest"
}

sha_of() { [[ -f "$1" ]] && sha256sum -- "$1" | cut -d' ' -f1 || printf ''; }

record() { # record <platform> <type> <path> [sha256]
  run mkdir -p "$STATE_DIR"
  if [[ $DRY_RUN -eq 0 ]]; then
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" >>"${MANIFEST}.new"
  fi
  return 0
}

# ------------------------------------------------------------- manifest header
# The manifest is a TSV of managed entries plus `# ` comment lines carrying
# run-level metadata. The header records the install mode (workspace or
# no-workspace), the adapter set and the core location, so every later lifecycle
# command reads the mode back instead of guessing it. Comment lines are never
# parsed as file entries, so entries for adapters this run does not touch stay
# untouched. Never put credentials or target data here: this file lives in HOME.
record_meta() { # record_meta <key> <value>
  run mkdir -p "$STATE_DIR"
  if [[ $DRY_RUN -eq 0 ]]; then
    printf '# bbo_meta\t%s\t%s\n' "$1" "$2" >>"${MANIFEST}.new"
  fi
  return 0
}

manifest_meta() { # manifest_meta <manifest> <key>
  [[ -f "$1" ]] || return 0
  awk -F'\t' -v key="$2" '$1 == "# bbo_meta" && $2 == key { print $3; exit }' "$1"
}

# Mode recorded in a manifest. Empty means the manifest predates mode recording;
# at that time workspace mode was the only mode, so callers treat empty as
# workspace mode and migrate it on the next install/update.
manifest_mode() { # manifest_mode [manifest]
  case "$(manifest_meta "${1:-$MANIFEST}" bbo_mode)" in
    no-workspace) printf 'no-workspace' ;;
    workspace)    printf 'workspace' ;;
    *)            printf '' ;;
  esac
}

write_meta() {
  record_meta schema 2
  record_meta bbo_mode "$(mode_label)"
  record_meta bbo_version "$VERSION"
  record_meta installed_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  record_meta workspace "$WORKSPACE"
  record_meta core_dir "${STATE_DIR}/core"
  record_meta platforms "$PLATFORMS"
}

is_skipped() { # is_skipped <path>
  local p="$1" s
  for s in "${SKIP_LIST[@]:-}"; do
    [[ -n "$s" && "$s" == "$p" ]] && return 0
  done
  return 1
}

# install_file <src> <dst> <platform> <kind>
install_file() {
  local src="$1" dst="$2" platform="$3" kind="${4:-config}"
  # Paths the operator edited by hand win over the repository copy.
  if is_skipped "$dst"; then
    pass "left your edited version: ${dst#"$TARGET_HOME"/}"
    record "$platform" local-edit "$dst" "$(sha_of "$dst")"
    return 0
  fi
  if [[ -f "$dst" ]] && cmp -s "$src" "$dst" && [[ $FORCE -eq 0 ]]; then
    pass "unchanged: ${dst#"$TARGET_HOME"/}"
    record "$platform" file "$dst" "$(sha_of "$dst")"
    return 0
  fi
  if [[ -e "$dst" ]]; then
    backup_path "$dst"
    warn "backed up and replaced: ${dst#"$TARGET_HOME"/}"
  fi
  run mkdir -p "$(dirname "$dst")"
  run cp "$src" "$dst"
  pass "installed: ${dst#"$TARGET_HOME"/}"
  record "$platform" file "$dst" "$(sha_of "$src")"
}

# install_tree <srcdir> <dstdir> <platform> [protect_existing]
# protect_existing=1 -> never overwrite a path that already exists (used for the
# 10 preserved skills, which this project must not modify).
install_tree() {
  local srcdir="$1" dstdir="$2" platform="$3" protect="${4:-0}"
  local f rel dst
  while IFS= read -r -d '' f; do
    rel="${f#"$srcdir"/}"
    dst="${dstdir}/${rel}"
    if [[ $protect -eq 1 && -e "$dst" ]]; then
      pass "preserved (already installed): ${dst#"$TARGET_HOME"/}"
      record "$platform" preserved "$dst" "$(sha_of "$dst")"
      continue
    fi
    install_file "$f" "$dst" "$platform"
  done < <(find "$srcdir" -type f -print0 | sort -z)
}

# append_managed_block <file> <fragment> <platform>
# Idempotent merge: replaces the block between markers, never touches the rest.
append_managed_block() {
  local file="$1" fragment="$2" platform="$3"
  local start_line end_line
  if [[ -f "$file" ]] && grep -qF "$BEGIN_MARK" "$file"; then
    start_line="$(grep -nF "$BEGIN_MARK" "$file" | head -1 | cut -d: -f1)"
    end_line="$(grep -nF "$END_MARK" "$file" | head -1 | cut -d: -f1)"
    if [[ -z "$end_line" || "$end_line" -lt "$start_line" ]]; then
      die "corrupt managed block in $file (END before BEGIN)"
    fi
    if [[ $DRY_RUN -eq 1 ]]; then pass "dry: would refresh managed block in $file"; return 0; fi
    backup_path "$file"
    local tmp; tmp="$(mktemp)"
    {
      sed -n "1,$((start_line-1))p" "$file"
      printf '%s\n' "$BEGIN_MARK"
      cat "$fragment"
      printf '%s\n' "$END_MARK"
      sed -n "$((end_line+1)),\$p" "$file"
    } >"$tmp"
    mv "$tmp" "$file"
    pass "refreshed managed block: ${file#"$TARGET_HOME"/}"
    record "$platform" block "$file" "$(sha_of "$file")"
  else
    if [[ -e "$file" ]]; then backup_path "$file"; fi
    if [[ $DRY_RUN -eq 1 ]]; then pass "dry: would append managed block to $file"; return 0; fi
    run mkdir -p "$(dirname "$file")"
    {
      printf '\n%s\n' "$BEGIN_MARK"
      cat "$fragment"
      printf '%s\n' "$END_MARK"
    } >>"$file"
    pass "added managed block: ${file#"$TARGET_HOME"/}"
    record "$platform" block "$file" "$(sha_of "$file")"
  fi
}

core_scripts_dir() { printf '%s' "${TARGET_HOME}/.bug-bounty-operator/core/scripts"; }
core_engine_dir()  { printf '%s' "${TARGET_HOME}/.bug-bounty-operator/core/engine"; }
core_docs_dir()    { printf '%s' "${TARGET_HOME}/.bug-bounty-operator/core/bug-bounty"; }
core_payloads_dir(){ printf '%s' "${TARGET_HOME}/.bug-bounty-operator/core/payload-library"; }

# ------------------------------------------------------------------ shared core
install_core() {
  printf '\n== Shared core ==\n'
  run mkdir -p "$STATE_DIR"
  install_tree "$REPO_ROOT/core/bug-bounty"      "$(core_docs_dir)"     core 0
  install_tree "$REPO_ROOT/core/payload-library" "$(core_payloads_dir)" core 0
  install_tree "$REPO_ROOT/core/engine"          "$(core_engine_dir)"   core 0
  install_tree "$REPO_ROOT/core/scripts"         "$(core_scripts_dir)"  core 0
  if [[ $DRY_RUN -eq 0 ]]; then chmod +x "$(core_scripts_dir)"/*.py "$(core_scripts_dir)"/*.sh 2>/dev/null || true; fi

  # Workspace scaffolder template + helper commands: additive only.
  if [[ $NO_WORKSPACE -eq 1 ]]; then
    pass "--no-workspace: program workspace left untouched"
    pass "helper commands stay available at ${STATE_DIR#"$TARGET_HOME"/}/core/scripts/"
  else
    if [[ -d "$REPO_ROOT/core/workspace-template" ]]; then
      run mkdir -p "${WORKSPACE}"
      install_tree "$REPO_ROOT/core/workspace-template" "${WORKSPACE}/_template" core 1
    fi
    if [[ -d "${WORKSPACE}/bin" || $DRY_RUN -eq 0 ]]; then
      run mkdir -p "${WORKSPACE}/bin"
      install_tree "$REPO_ROOT/core/scripts" "${WORKSPACE}/bin" core 1
      pass "helper commands available in ${WORKSPACE#"$TARGET_HOME"/}/bin"
    fi
  fi
  pass "shared core installed at ${STATE_DIR#"$TARGET_HOME"/}/core"
}

# ------------------------------------------------------ workspace-mode helpers
# The workspace-scoped parts of the Claude Code and Copilot adapters write into
# the program workspace. In no-workspace mode they must be skipped, never
# redirected: the point of the flag is that no engagement directory is touched.
# The capability itself survives in the shared core, so this is reported as a
# deliberate skip rather than a failure.
workspace_write_allowed() {
  if [[ $NO_WORKSPACE -eq 1 ]]; then
    warn "no-workspace mode: not writing $1 (the shared core is still available)"
    return 1
  fi
  return 0
}

# --------------------------------------------------------------- opencode add.
install_opencode() {
  printf '\n== Adapter: OpenCode ==\n'
  local cfg="${TARGET_HOME}/.config/opencode"
  command -v opencode >/dev/null 2>&1 || warn "opencode binary not found; files installed but unverified at runtime"

  install_tree "$REPO_ROOT/agents" "${cfg}/agents" opencode 0

  # The 10 preserved skills: copied only when absent, never modified.
  install_tree "$REPO_ROOT/core/skills" "${cfg}/skills" opencode 1

  # Global instructions: managed block, rest of the user's AGENTS.md untouched.
  append_managed_block "${cfg}/AGENTS.md" "$REPO_ROOT/adapters/opencode/AGENTS.fragment.md" opencode

  # MCP: report-only. Never rewrite the user's opencode config.
  if [[ $HEXSTRIKE -eq 1 ]]; then
    if grep -qs 'hexstrike' "${cfg}/opencode.jsonc" "${cfg}/opencode.json" 2>/dev/null; then
      pass "hexstrike-ai MCP already configured (left untouched)"
      record opencode preserved "${cfg}/opencode.jsonc"
    else
      warn "hexstrike-ai MCP not found; add it manually (see adapters/opencode/opencode.jsonc.example)"
    fi
  fi
}

# ------------------------------------------------------------ claude code add.
install_claude_code() {
  printf '\n== Adapter: Claude Code ==\n'
  local cfg="${TARGET_HOME}/.claude"
  command -v claude >/dev/null 2>&1 || warn "claude binary not found; files installed but unverified at runtime"

  local src dst
  for src in "$REPO_ROOT"/adapters/claude-code/agents/*.md; do
    [[ -e "$src" ]] || continue
    dst="${cfg}/agents/$(basename "$src")"
    install_file "$src" "$dst" claude-code
  done

  # Skills: materialised from the shared core into <cfg>/skills/<name>/SKILL.md.
  # Existing skill directories are kept, so operator edits survive updates.
  if command -v python3 >/dev/null 2>&1; then
    if [[ $DRY_RUN -eq 1 ]]; then
      pass "dry: would validate and install shared skills into ${cfg#"$TARGET_HOME"/}/skills"
    else
      run mkdir -p "${cfg}/skills"
      if python3 -I "$REPO_ROOT/tools/convert-skills.py" "$REPO_ROOT/core/skills" "${cfg}/skills" \
           >/dev/null 2>/tmp/.bbo-skills.$$; then
        pass "shared skills available in ${cfg#"$TARGET_HOME"/}/skills ($(grep -c WROTE /tmp/.bbo-skills.$$ || true) written, rest kept)"
      else
        fail "skill conversion failed:"; sed 's/^/      /' /tmp/.bbo-skills.$$ >&2
      fi
      rm -f /tmp/.bbo-skills.$$
      record claude-code tree "${cfg}/skills"
    fi
  else
    warn "python3 not found; skipped Claude Code skill installation"
  fi

  # Project instructions: managed block in the workspace CLAUDE.md.
  if workspace_write_allowed "workspace CLAUDE.md instructions"; then
    append_managed_block "${WORKSPACE}/CLAUDE.md" "$REPO_ROOT/adapters/claude-code/CLAUDE.fragment.md" claude-code
  fi

  # MCP: project-scoped .mcp.json, additive merge only.
  if [[ $HEXSTRIKE -eq 1 ]]; then
    if workspace_write_allowed "project .mcp.json"; then
      local mcp_file="${WORKSPACE}/.mcp.json"
      if [[ -e "$mcp_file" ]] && grep -qs 'hexstrike' "$mcp_file"; then
        pass "hexstrike MCP already declared in .mcp.json (left untouched)"
        record claude-code preserved "$mcp_file"
      else
        install_file "$REPO_ROOT/adapters/claude-code/mcp.hexstrike.json" "$mcp_file" claude-code
      fi
    fi
  fi
}

# ----------------------------------------------------------------- copilot add.
install_copilot() {
  printf '\n== Adapter: GitHub Copilot ==\n'
  command -v code >/dev/null 2>&1 || warn "VS Code not found; files installed but unverified at runtime"

  if workspace_write_allowed "Copilot repository instructions"; then
    local ghdir="${WORKSPACE}/.github"
    install_file "$REPO_ROOT/adapters/github-copilot/copilot-instructions.md" \
                 "${ghdir}/copilot-instructions.md" copilot
    if [[ -d "$REPO_ROOT/adapters/github-copilot/agents" ]]; then
      install_tree "$REPO_ROOT/adapters/github-copilot/agents" "${ghdir}/agents" copilot 0
    fi
  fi
  warn "Copilot has no skill/permission/subagent parity; limitations documented in docs/COMPATIBILITY.md"
}

# ---------------------------------------------------------------------- HexStrike
check_hexstrike() {
  [[ $HEXSTRIKE -eq 1 ]] || return 0
  printf '\n== HexStrike MCP (optional) ==\n'
  if command -v hexstrike_mcp >/dev/null 2>&1; then
    pass "hexstrike_mcp binary found"
  else
    warn "hexstrike_mcp binary not found; the workflow runs without it using native tools"
  fi
  if curl -s -m 3 -o /dev/null "http://localhost:8888/" 2>/dev/null; then
    pass "hexstrike server responding on localhost:8888"
  else
    warn "hexstrike server not responding on localhost:8888 (start it before a hunt)"
  fi
}

# ----------------------------------------------------------------------- main
main() {
  printf 'Bug Bounty Operator installer v%s\n' "$VERSION"
  printf 'repo:      %s\nhome:      %s\nworkspace: %s\nplatforms: %s\nmode:      %s\n' \
    "$REPO_ROOT" "$TARGET_HOME" "$WORKSPACE" "${PLATFORMS:-<prompt>}" "$(mode_label)"
  [[ $DRY_RUN -eq 1 ]] && printf 'dry run:   yes\n'

  check_dependencies

  # A mode switch is a lifecycle decision, not a side effect of a reinstall.
  # Everything this project installed before is described by the old mode; the
  # shared core carries over but the workspace-scoped files would be left behind
  # (switching to no-workspace) or silently recreated (switching out of it). The
  # safe sequence is uninstall, then install with the mode you want.
  if [[ -f "$MANIFEST" ]]; then
    prev_mode="$(manifest_mode "$MANIFEST")"
    if [[ -n "$prev_mode" && "$prev_mode" != "$(mode_label)" ]]; then
      hint="./uninstall.sh && ./install.sh"
      [[ $NO_WORKSPACE -eq 1 ]] && hint="./uninstall.sh && ./install.sh --no-workspace"
      die "this installation is in '$prev_mode' mode; refusing to switch to '$(mode_label)' automatically. Run: $hint"
    fi
    if [[ -z "$prev_mode" ]]; then
      warn "manifest has no recorded mode (pre-0.2 format); treating it as workspace mode and migrating it"
    fi
  fi

  # Record run-level metadata first: mode, version, adapter set, core location.
  if [[ $DRY_RUN -eq 0 ]]; then run mkdir -p "$STATE_DIR"; rm -f "${MANIFEST}.new"; fi

  if [[ -z "$PLATFORMS" ]]; then
    local detected; detected="$(detect_terminals)"
    printf '\nDetected AI terminals: %s\n' "${detected:-none}"
    if [[ -t 0 ]]; then
      printf 'Install for which platforms? [1] opencode [2] claude-code [3] copilot [4] all: '
      read -r choice
      case "$choice" in
        1) PLATFORMS="opencode" ;; 2) PLATFORMS="claude-code" ;;
        3) PLATFORMS="copilot"  ;; 4) PLATFORMS="all" ;;
        *) die "invalid selection: $choice" ;;
      esac
    else
      PLATFORMS="${detected:-opencode}"
      warn "non-interactive shell; defaulting to: $PLATFORMS"
    fi
  fi
  [[ "$PLATFORMS" == "all" ]] && PLATFORMS="opencode,claude-code,copilot"

  write_meta

  # Entries belonging to a platform this run does not touch are carried over, so
  # reinstalling one adapter never orphans another adapter's files. Comment lines
  # (metadata) are never carried: write_meta above re-emits them for this run.
  if [[ $DRY_RUN -eq 0 && -f "$MANIFEST" ]]; then
    carried=0
    while IFS=$'\t' read -r p_plat p_kind p_path p_sha rest; do
      [[ -n "${p_plat:-}" && "$p_plat" != "# bbo_meta" && "$p_plat" != "core" ]] || continue
      case ",$PLATFORMS," in
        *",$p_plat,"*) ;;
        *) printf '%s\t%s\t%s\t%s\n' "$p_plat" "$p_kind" "$p_path" "${p_sha:-}" >>"${MANIFEST}.new"
           carried=$((carried+1)) ;;
      esac
    done <"$MANIFEST"
    [[ $carried -gt 0 ]] && pass "kept $carried manifest entries for adapters not selected this run"
  fi

  install_core
  case ",$PLATFORMS," in *,opencode,*)     install_opencode ;; esac
  case ",$PLATFORMS," in *,claude-code,*)  install_claude_code ;; esac
  case ",$PLATFORMS," in *,copilot,*)      install_copilot ;; esac
  check_hexstrike
  pass "HackerOne API (optional): run core/scripts/setup-hackerone-credentials.py once in your own terminal; agents then load credentials automatically (never via chat)"

  # Rebuild the manifest atomically: a run describes the install as it now is,
  # rather than appending a fresh copy of every entry on each invocation.
  if [[ $DRY_RUN -eq 0 && -f "${MANIFEST}.new" ]]; then
    mv -f "${MANIFEST}.new" "$MANIFEST"
  fi

  printf '\nInstalled with: PASS=%d WARN=%d FAIL=%d\n' "$PASS_N" "$WARN_N" "$FAIL_N"
  if [[ $DRY_RUN -eq 1 ]]; then
    printf 'Dry run complete. Nothing was changed.\n'
  else
    printf 'Manifest: %s\nBackups:  %s\nNext:     ./doctor.sh\n' \
      "${MANIFEST#"$TARGET_HOME"/}" "${BACKUP_ROOT#"$TARGET_HOME"/}"
  fi
  [[ $FAIL_N -eq 0 ]]
}

main "$@"
