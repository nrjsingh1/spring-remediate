"""Build a rule-id -> CWE map from the pinned Semgrep rules."""
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path

import yaml

RULES = Path("tools/semgrep-rules/java")
OUT = Path("configs/cwe_map_semgrep.json")
TARGET = {89, 22, 79, 918, 502, 611, 352, 200}  # our 8 Track A weakness types


def cwe_numbers(meta):
    value = meta.get("cwe") or []
    if isinstance(value, str):
        value = [value]
    return sorted({int(n) for s in value for n in re.findall(r"CWE-(\d+)", str(s))})


rules = {}
for f in sorted(RULES.rglob("*.yaml")):
    doc = yaml.safe_load(f.read_text()) or {}
    for r in doc.get("rules", []):
        cwes = cwe_numbers(r.get("metadata") or {})
        rules[r["id"]] = {
            "file": str(f.relative_to(RULES)),
            "cwe": cwes,
            "in_scope": sorted(set(cwes) & TARGET),
        }

OUT.write_text(json.dumps(rules, indent=1, sort_keys=True) + "\n")
per_cwe = Counter(c for r in rules.values() for c in r["in_scope"])
print(f"{len(rules)} rules, {sum(1 for r in rules.values() if r['cwe'])} with a CWE, "
      f"{sum(1 for r in rules.values() if r['in_scope'])} in scope -> {OUT}")
print("rules per in-scope CWE:", dict(sorted(per_cwe.items())))
# SpotBugs side: Find Security Bugs lists every bug pattern with its CWE inside the plugin jar.
cfg = Path("configs/spotbugs.yaml").read_text()
fsb = re.search(r"^findsecbugs_version:\s*(\S+)", cfg, re.M).group(1)
jar = Path(f"tools/findsecbugs/findsecbugs-plugin-{fsb}.jar")
with zipfile.ZipFile(jar) as z:
    plugin = ET.fromstring(z.read("findbugs.xml"))
patterns = {}
for b in plugin.iter("BugPattern"):
    cwe = int(b.get("cweid")) if b.get("cweid") else None
    patterns[b.get("type")] = {"cwe": cwe, "in_scope": cwe in TARGET}
out2 = Path("configs/cwe_map_spotbugs.json")
out2.write_text(json.dumps(patterns, indent=1, sort_keys=True) + "\n")
print(f"{len(patterns)} SpotBugs patterns, {sum(p['in_scope'] for p in patterns.values())} in scope -> {out2}")