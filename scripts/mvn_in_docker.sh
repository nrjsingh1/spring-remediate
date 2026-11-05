#!/usr/bin/env bash
# Run Maven inside the pinned image on an app folder.
# Usage: scripts/mvn_in_docker.sh <app-dir> [maven args...]   (default: test)
set -euo pipefail
cd "$(dirname "$0")/.."
APP=$(cd "$1" && pwd); shift
IMAGE=spring-remediate-java:17
docker image inspect "$IMAGE" >/dev/null 2>&1 || docker build -q -t "$IMAGE" -f docker/Dockerfile.java docker >/dev/null
docker run --rm -v "$APP":/work -v sr-m2-cache:/root/.m2 "$IMAGE" "${@:-test}"
