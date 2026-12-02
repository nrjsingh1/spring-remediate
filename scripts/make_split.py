"""Freeze the dev / held-out split of Track A (about 30% / 70%, stratified by CWE, fixed seed).
Usage: uv run python scripts/make_split.py   (refuses to overwrite an existing split.json: the split is frozen)"""
import json, pathlib, random, yaml
ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "benchmark/split.json"
assert not OUT.exists(), "split.json exists: it is frozen. Delete it deliberately only before any tuning."
by_cwe = {}
for d in sorted(p for p in (ROOT / "benchmark/cases").iterdir() if p.is_dir()):
    c = yaml.safe_load((d / "case.yaml").read_text())
    if c["track"] == "A": by_cwe.setdefault(c["cwe"], []).append(c["id"])
rng = random.Random(20261202)
dev, held = [], []
for i, cwe in enumerate(sorted(by_cwe)):
    ids = by_cwe[cwe]; k = 2 if i < 4 else 1          # 4 types give 2 dev cases, 4 give 1 -> 12 dev of 40
    pick = set(rng.sample(ids, k))
    dev += [x for x in ids if x in pick]; held += [x for x in ids if x not in pick]
OUT.write_text(json.dumps({"seed": 20261202, "frozen_on": "2026-12-02", "dev": sorted(dev), "heldout": sorted(held)}, indent=1) + "\n")
print(len(dev), "dev,", len(held), "held-out")
