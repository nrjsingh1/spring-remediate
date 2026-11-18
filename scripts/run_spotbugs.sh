#!/usr/bin/env bash
# Run pinned SpotBugs + Find Security Bugs on an app folder (post-fix re-scan).
# Usage: scripts/run_spotbugs.sh <app-dir> <out.json>
# Runs in Docker with no network (the cache must be warm), like the harness.
set -euo pipefail
cd "$(dirname "$0")/.."
cfg=configs/spotbugs.yaml
plugin=$(awk '/^spotbugs_maven_plugin:/{print $2}' $cfg)
fsb=$(awk '/^findsecbugs_version:/{print $2}' $cfg)
cat=$(awk '/^keep_category:/{print $2}' $cfg)
excl=$(awk -F'[][]' '/^exclude_modules:/{print $2}' $cfg \
  | awk -F, '{for(i=1;i<=NF;i++){gsub(/ /,"",$i); printf "%s!%s",(i>1?",":""),$i}}')
scripts/fetch_findsecbugs.sh >/dev/null
APP=$(cd "$1" && pwd)
mkdir -p "$(dirname "$2")"
docker run --rm --network none -v "$APP":/work -v "$PWD/tools/findsecbugs":/fsb:ro \
  -v sr-m2-cache:/root/.m2 spring-remediate-java:17 -o -q -pl "$excl" -DskipTests \
  -Dspotbugs.pluginList=/fsb/findsecbugs-plugin-$fsb.jar \
  compile com.github.spotbugs:spotbugs-maven-plugin:$plugin:spotbugs
python3 - "$APP" "$cat" "$2" <<'PY'
import sys, glob, json, os
import xml.etree.ElementTree as ET
app, cat, out = sys.argv[1:4]
res = []
for f in sorted(glob.glob(os.path.join(app, '*/target/spotbugsXml.xml'))):
    mod = os.path.relpath(f, app).split('/')[0]
    for b in ET.parse(f).getroot().findall('BugInstance'):
        if b.get('category') != cat:
            continue
        sl = b.find('SourceLine')
        res.append(dict(module=mod, type=b.get('type'), priority=int(b.get('priority')),
                        cls=sl.get('classname'), line=int(sl.get('start') or 0)))
res.sort(key=lambda r: (r['module'], r['cls'], r['line'], r['type']))
json.dump(res, open(out, 'w'), indent=1)
print(f'spotbugs: {len(res)} {cat} findings -> {out}')
PY