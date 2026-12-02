#!/usr/bin/env bash
# Check that a case is valid: security test FAILS on the vulnerable version and PASSES on the
# reference-fixed version; functional tests pass on both. Offline Docker Maven, temp copy of the base app.
# Usage: scripts/check_case.sh benchmark/cases/<id>
set -euo pipefail
cd "$(dirname "$0")/.."
CASE=$(cd "$1" && pwd)
uv run python scripts/validate_case.py "$CASE"
get() { uv run python -c "import yaml,sys;c=yaml.safe_load(open('$CASE/case.yaml'));print($1)"; }
APP=$(get "c['base_app']"); MOD=$(get "c['module']")
SEC=$(get "c['security_test']['class'].split('.')[-1]")
FUNC=$(get "','.join(t.split('.')[-1] for t in c['functional_tests'])")
COMMIT=$(uv run python -c "import yaml;print([a for a in yaml.safe_load(open('benchmark/base-apps.yaml'))['apps'] if a['name']=='$APP'][0]['commit'])")
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
git -C benchmark/base-apps/$APP archive "$COMMIT" | tar -x -C "$W"
# the app's git-commit-id plugin needs a commit in the work copy
(cd "$W" && git init -q && git add -A && git -c user.email=sr@local -c user.name=sr commit -qm base && git apply "$CASE/vulnerable.patch")
cp -R "$CASE/tests/." "$W/$MOD/"
# mvn_status <test classes> -> PASS | TESTFAIL | BUILDERR  (a build error is never accepted as a test failure)
mvn_status() {
  local out; out=$(SR_OFFLINE=1 scripts/mvn_in_docker.sh "$W" -pl "$MOD" -Dtest="$1" -Dsurefire.failIfNoSpecifiedTests=false test 2>&1 || true)
  if echo "$out" | grep -q "BUILD SUCCESS"; then echo PASS
  elif echo "$out" | grep -Eq "Tests run:.*(Failures: [1-9]|Errors: [1-9])"; then echo TESTFAIL
  else echo BUILDERR; echo "$out" | grep ERROR | head -5 >&2; fi
}
echo "== vulnerable: security test must FAIL (test failure, not build error)"
[ "$(mvn_status "$SEC")" = TESTFAIL ] && echo ok || { echo "BAD"; exit 1; }
echo "== vulnerable: functional tests must PASS"
[ "$(mvn_status "$FUNC")" = PASS ] && echo ok || { echo "BAD"; exit 1; }
(cd "$W" && git apply "$CASE/reference.patch")
echo "== fixed: security + functional tests must PASS"
[ "$(mvn_status "$SEC,$FUNC")" = PASS ] && echo ok || { echo "BAD"; exit 1; }
echo "CASE VALID: $(basename "$CASE")"
