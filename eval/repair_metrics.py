"""Summarise repair verdicts. Usage: uv run python -m eval.repair_metrics <config-id> [dev|heldout|all]
Fully correct rate = mean over repeats and cases; pass@1 = rep0 only; pass@3 = any of the repeats."""
import json, pathlib, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
import os as _os
RES = ROOT / _os.environ.get("SR_RESULTS", "results")   # results folder; SR_RESULTS=results_v2 reads the corrected verdicts
if "SR_RESULTS" not in _os.environ: print("WARNING: SR_RESULTS is not set, so this uses the ORIGINAL scoring in results/ (before the CWE-22-04 test correction). For the corrected scoring run scripts/rebuild_corrected_report.sh.", file=__import__("sys").stderr)
cfg = sys.argv[1]; which = sys.argv[2] if len(sys.argv) > 2 else "all"
split = json.loads((ROOT / "benchmark/split.json").read_text())
vs = [json.loads(p.read_text()) for p in sorted((RES / cfg).glob("*/rep*/verdict.json"))]
if which in ("dev", "heldout"): vs = [v for v in vs if v["case"] in split[which]]
def rate(rows): return sum(v["fully_correct"] for v in rows) / len(rows) if rows else float("nan")
def group(rows):
    cases = sorted({v["case"] for v in rows}); p1 = [any(v["fully_correct"] for v in rows if v["case"] == c and v["rep"] == 0) for c in cases]
    reps_per_case = min((len({v["rep"] for v in rows if v["case"] == c}) for c in cases), default=0)
    p3 = [any(v["fully_correct"] for v in rows if v["case"] == c) for c in cases]
    # pass@3 needs three repeats per case; with fewer (the strong-model runs have one) it was not evaluated
    return len(cases), len(rows), rate(rows), sum(p1) / len(cases), (sum(p3) / len(cases) if reps_per_case >= 3 else None)
L = [f"# {cfg} on {which}", "", "| Group | Cases | Runs | Fully correct (mean) | pass@1 | pass@3 | Edit not applied | Build fail | Security fail | Functional fail |", "|---|---|---|---|---|---|---|---|---|---|"]
def row(name, rows):
    n, r, m, p1, p3 = group(rows)
    na = sum(not v.get("edit_applied", False) for v in rows); bf = sum(v.get("edit_applied") and not v.get("build_ok") for v in rows)
    sf = sum(bool(v.get("build_ok")) and not v.get("security_pass") for v in rows); ff = sum(bool(v.get("build_ok")) and v.get("security_pass") and not v.get("functional_pass") for v in rows)
    L.append(f"| {name} | {n} | {r} | {m:.2f} | {p1:.2f} | {'n.e.' if p3 is None else f'{p3:.2f}'} | {na} | {bf} | {sf} | {ff} |")
row("all", vs)
for cwe in sorted({v["cwe"] for v in vs}): row(cwe, [v for v in vs if v["cwe"] == cwe])
L += ["", "pass@1 = first repeat; pass@3 = any of three repeats, n.e. (not evaluated) when fewer than three repeats exist. For R3F each repeat is one feedback episode of up to three attempts, so its pass@3 is any of three episodes."]
out = "\n".join(L); (RES / cfg / f"summary_{which}.md").write_text(out + "\n"); print(out)
