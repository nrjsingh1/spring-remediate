#!/usr/bin/env bash
# Download the pinned Find Security Bugs jar and check its SHA-1 against configs/spotbugs.yaml.
set -euo pipefail
cd "$(dirname "$0")/.."
ver=$(awk '/^findsecbugs_version:/{print $2}' configs/spotbugs.yaml)
want=$(awk '/^findsecbugs_sha1:/{print $2}' configs/spotbugs.yaml)
jar=tools/findsecbugs/findsecbugs-plugin-$ver.jar
mkdir -p tools/findsecbugs
[ -f "$jar" ] || curl -fL -o "$jar" \
  "https://repo1.maven.org/maven2/com/h3xstream/findsecbugs/findsecbugs-plugin/$ver/findsecbugs-plugin-$ver.jar"
have=$(shasum -a 1 "$jar" | awk '{print $1}')
[ "$have" = "$want" ] || { echo "ERROR: sha1 is $have, expected $want"; exit 1; }
echo "findsecbugs $ver ok ($have)"