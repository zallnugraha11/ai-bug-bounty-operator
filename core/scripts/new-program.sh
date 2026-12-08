#!/usr/bin/env bash
# Scaffold an isolated HackerOne program workspace without overwriting anything.
set -euo pipefail

ROOT="${HACKERONE_ROOT:-$HOME/Documents/hunt/hackerone}"
slug="${1:-}"

usage() {
  cat <<'EOF'
Usage: new-program.sh <program-slug>

Creates:
  $HACKERONE_ROOT/<program-slug>/{scope,recon,attack-surface,testing,evidence,findings,reports}

Rules:
  - slug must match ^[a-z0-9][a-z0-9-]{0,62}$
  - an existing directory is never overwritten
  - HACKERONE_ROOT can override the workspace root (used by self-tests)
EOF
}

if [[ -z "$slug" || "$slug" == "-h" || "$slug" == "--help" ]]; then
  usage
  [[ -n "$slug" ]] && exit 0
  exit 2
fi

if [[ ! "$slug" =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]]; then
  echo "REFUSE: invalid slug '$slug' (use lowercase letters, digits, hyphen; max 63 chars)" >&2
  exit 2
fi

if [[ ! -d "$ROOT/_template" ]]; then
  echo "REFUSE: template directory not found: $ROOT/_template" >&2
  exit 2
fi

dest="$ROOT/$slug"
if [[ -e "$dest" ]]; then
  echo "REFUSE: destination already exists: $dest" >&2
  exit 1
fi

umask 022
mkdir -p "$dest"/{scope,recon,attack-surface,testing,evidence,findings/candidates,findings/attack-paths,reports}

if [[ -f "$ROOT/_template/README.md" ]]; then
  cp "$ROOT/_template/README.md" "$dest/README.md"
fi

for d in scope recon attack-surface testing evidence findings reports findings/candidates findings/attack-paths; do
  touch "$dest/$d/.gitkeep"
done

created_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
cat > "$dest/workspace.json" <<EOF
{
  "schema_version": "1.0",
  "program_slug": "$slug",
  "created_at": "$created_at",
  "status": "initialized",
  "scope_gate": "scope/program-intelligence.json",
  "active_testing_allowed": false,
  "notes": "Set active_testing_allowed=true only after Program Intelligence validates scope and policy."
}
EOF

printf '%s\n' "$dest"
