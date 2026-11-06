#!/usr/bin/env bash
# Fetch the Semgrep rules repo at the commit pinned in configs/semgrep.yaml (Java rules only).
set -euo pipefail
cd "$(dirname "$0")/.."
repo=$(awk '/^rules_repo:/{print $2}' configs/semgrep.yaml)
commit=$(awk '/^rules_commit:/{print $2}' configs/semgrep.yaml)
path=$(awk '/^rules_path:/{print $2}' configs/semgrep.yaml)
dir=tools/semgrep-rules
if [ ! -d "$dir/.git" ]; then
  git clone --quiet --filter=blob:none --no-checkout "$repo" "$dir"
  git -C "$dir" sparse-checkout set --no-cone "$path" >/dev/null
fi
git -C "$dir" fetch --quiet origin "$commit"
git -C "$dir" checkout --quiet --detach "$commit"
[ "$(git -C "$dir" rev-parse HEAD)" = "$commit" ] || { echo "ERROR: rules not at $commit"; exit 1; }
echo "OK  semgrep-rules @ ${commit:0:12}"
