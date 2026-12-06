"""Precision under two duplicate-alert policies (no API, no Docker). Writes results/precision_policies.md.
Primary policy (dedup): alerts that hit the same label are one detection of that vulnerability; an alert is a false positive only if it hits no label.
Sensitivity (strict, as the one-match-per-label wording in benchmark/CASE_FORMAT.md): the first alert hitting a label is the detection; every further alert hitting the
same label is also counted as a false positive. Alerts in a labelled file that hit no label are false positives under both policies. Chosen before computing the scores."""
import json, pathlib, statistics
from eval.detection_metrics import runs, ROOT, RES

def counts(r):
    lab = json.loads((ROOT / "benchmark/cases" / r["case"] / "labels.json").read_text())["vulnerabilities"]
    def hit(f, l): return f["file"] == l["file"] and ((f["start"] <= l["end_line"] and f["end"] >= l["start_line"]) or (f.get("method") and f["method"].lower() == l["method"].lower()))
    found = sum(any(hit(f, l) for f in r["vulnerable"]) for l in lab)
    hits = [f for f in r["vulnerable"] if any(hit(f, l) for l in lab)]; unmatched = len(r["vulnerable"]) - len(hits)
    return found, unmatched, max(0, len(hits) - found), len(lab)

rows = ["| Config | Runs | Alerts hitting an already-matched label (extra duplicates) | Precision, dedup (primary) | Precision, strict (sensitivity) | Recall |", "|---|---|---|---|---|---|"]
for cfg in ("D0", "D1", "D2", "D3", "D3S"):
    R = runs(cfg)
    if not R: continue
    reps = sorted({r["rep"] for r in R}); P1, P2, RC = [], [], []; dup_total = 0
    for k in reps:
        c = [counts(r) for r in R if r["rep"] == k]; tp = sum(x[0] for x in c); un = sum(x[1] for x in c); dup = sum(x[2] for x in c); lab = sum(x[3] for x in c)
        P1.append(tp / (tp + un) if tp + un else 0); P2.append(tp / (tp + un + dup) if tp + un + dup else 0); RC.append(tp / lab); dup_total += dup
    rows.append(f"| {cfg} | {len(R)} | {dup_total} | {statistics.mean(P1):.3f} | {statistics.mean(P2):.3f} | {statistics.mean(RC):.3f} |")
out = "# Precision under two duplicate-alert policies\n\n" + "\n".join(rows) + "\n"
(RES / "precision_policies.md").write_text(out); print(out)
