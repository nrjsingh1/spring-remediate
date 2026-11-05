#!/usr/bin/env bash
# Clone every base app in benchmark/base-apps.yaml and check out its pinned commit.
# Safe to re-run: an existing clone is reset to the pinned commit.
set -euo pipefail
cd "$(dirname "$0")/.."
YAML=benchmark/base-apps.yaml
DEST=benchmark/base-apps

# Read name/repo/commit triples from the YAML (simple format, no yq needed).
awk '/- name:/{n=$3} /repo:/{r=$2} /commit:/{print n, r, $2}' "$YAML" |
while read -r name repo commit; do
  dir="$DEST/$name"
  if [ ! -d "$dir/.git" ]; then
    echo "Cloning $name"
    git clone --quiet "$repo" "$dir"
  fi
  git -C "$dir" fetch --quiet origin "$commit"
  git -C "$dir" checkout --quiet --detach "$commit"
  actual=$(git -C "$dir" rev-parse HEAD)
  [ "$actual" = "$commit" ] || { echo "ERROR: $name is at $actual, expected $commit"; exit 1; }
  echo "OK  $name @ ${commit:0:12}"
done
