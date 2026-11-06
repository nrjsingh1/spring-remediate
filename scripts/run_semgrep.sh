#!/usr/bin/env bash
# Run pinned Semgrep with the pinned rules on an app folder.
# Usage: scripts/run_semgrep.sh <app-dir> <out.json>
set -euo pipefail
cd "$(dirname "$0")/.."
want=$(awk '/^semgrep_version:/{print $2}' configs/semgrep.yaml)
have=$(semgrep --version)
[ "$have" = "$want" ] || { echo "ERROR: semgrep $have installed, $want pinned"; exit 1; }
path=$(awk '/^rules_path:/{print $2}' configs/semgrep.yaml)
mkdir -p "$(dirname "$2")"
semgrep scan --config "tools/semgrep-rules/$path" --metrics=off --disable-version-check \
  --exclude=src/test --exclude=target --json -q -o "$2" "$1"
python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(f'semgrep: {len(d[\"results\"])} findings, {len(d[\"errors\"])} errors -> {sys.argv[1]}')" "$2"
