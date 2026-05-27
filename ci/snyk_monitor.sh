#!/usr/bin/env bash
# Run `snyk monitor` for every project declared in rush.json so that
# vulnerability snapshots are pushed to Snyk before the remediation
# script queries them.
#
# Required env vars:
#   SNYK_TOKEN      Snyk API token (also picked up automatically by the CLI)
#   SNYK_ORG        Snyk organisation slug or ID
#
# Optional:
#   RUSH_JSON       Path to rush.json (defaults to repo root)
#   SNYK_ARGS       Extra arguments forwarded to every `snyk monitor` call
#
# Usage in CI (GitHub Actions example):
#   - name: Snyk monitor all projects
#     env:
#       SNYK_TOKEN: ${{ secrets.SNYK_TOKEN }}
#       SNYK_ORG: my-snyk-org
#     run: bash ci/snyk_monitor.sh

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUSH_JSON="${RUSH_JSON:-$REPO_ROOT/rush.json}"
SNYK_ORG="${SNYK_ORG:-}"
SNYK_ARGS="${SNYK_ARGS:-}"

if [[ -z "${SNYK_TOKEN:-}" ]]; then
  echo "ERROR: SNYK_TOKEN is not set" >&2
  exit 1
fi

if [[ ! -f "$RUSH_JSON" ]]; then
  echo "ERROR: rush.json not found at $RUSH_JSON" >&2
  exit 1
fi

# Parse project folders out of rush.json using Python (already available in
# the same virtualenv that runs the remediation script).
PROJECTS=$(python3 - <<'PYEOF'
import json, re, sys

path = sys.argv[1] if len(sys.argv) > 1 else "rush.json"
with open(path) as f:
    content = re.sub(r'(?m)//[^\n"]*$', '', f.read())
    content = re.sub(r',\s*([\]}])', r'\1', content)
    data = json.loads(content)

for p in data.get("projects", []):
    print(p.get("projectFolder", ""))
PYEOF
"$RUSH_JSON")

FAILED=()
SUCCESS=0

while IFS= read -r project_folder; do
  [[ -z "$project_folder" ]] && continue

  abs_folder="$REPO_ROOT/$project_folder"
  pkg_json="$abs_folder/package.json"

  if [[ ! -f "$pkg_json" ]]; then
    echo "WARN: package.json not found for $project_folder — skipping"
    continue
  fi

  echo "→ snyk monitor: $project_folder"

  monitor_args=(
    monitor
    "--file=$pkg_json"
    "--package-manager=pnpm"
  )

  if [[ -n "$SNYK_ORG" ]]; then
    monitor_args+=("--org=$SNYK_ORG")
  fi

  # shellcheck disable=SC2206
  [[ -n "$SNYK_ARGS" ]] && monitor_args+=($SNYK_ARGS)

  if snyk "${monitor_args[@]}"; then
    (( SUCCESS++ )) || true
  else
    echo "WARN: snyk monitor failed for $project_folder (exit $?)" >&2
    FAILED+=("$project_folder")
  fi

done <<< "$PROJECTS"

echo ""
echo "snyk monitor complete: $SUCCESS succeeded, ${#FAILED[@]} failed"

if [[ ${#FAILED[@]} -gt 0 ]]; then
  echo "Failed projects:"
  for p in "${FAILED[@]}"; do
    echo "  - $p"
  done
  exit 1
fi
