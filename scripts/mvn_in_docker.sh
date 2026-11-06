#!/usr/bin/env bash
# Run Maven inside the pinned image on an app folder.
# Usage: scripts/mvn_in_docker.sh <app-dir> [maven args...]   (default: test)
# Set SR_OFFLINE=1 to run with no network and Maven offline (needs a warm cache).
# The harness always uses offline mode: reproducible, and vulnerable code cannot reach out.
set -euo pipefail
cd "$(dirname "$0")/.."
APP=$(cd "$1" && pwd); shift
IMAGE=spring-remediate-java:17
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" -f docker/Dockerfile.java docker >/dev/null
NET=(); OFF=()
if [ "${SR_OFFLINE:-0}" = "1" ]; then NET=(--network none); OFF=(-o); fi
docker run --rm ${NET[@]+"${NET[@]}"} -v "$APP":/work -v sr-m2-cache:/root/.m2 "$IMAGE" ${OFF[@]+"${OFF[@]}"} "${@:-test}"
