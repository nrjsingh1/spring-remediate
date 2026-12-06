"""RQ5 failure analysis. Usage: uv run python -m eval.failures
Repair: each non-fully-correct run gets one category. Detection: missed, wrong type, false alarm, alarm on fixed code. Writes results/failure_analysis.md."""
import collections, json, pathlib
ROOT = pathlib.Path(__file__).resolve().parent.parent
import os as _os
RES = ROOT / _os.environ.get("SR_RESULTS", "results")   # results folder; SR_RESULTS=results_v2 reads the corrected verdicts
def repair_category(v):
    if v.get("error"): return "model call failed"
    if not v.get("edit_applied"): return "edit could not be applied (format/match)"
    if not v.get("build_ok"): return "does not compile"
    if not v.get("security_pass"): return "vulnerability remains"
    if not v.get("functional_pass"): return "vulnerability removed but behaviour broken"
    return "fully correct"
def main():
    L = ["# Failure analysis (RQ5)", "", "## Repair (B0 to R3: all 40 cases x 3 repeats; R3F: held-out x 3; B0S, R3S: held-out x 1; one category per run)", "", "| Category | " + " | ".join(["B0", "R1", "R2", "R3", "R3F", "B0S", "R3S"]) + " |", "|---|" + "---|" * 7]
    counts = {c: collections.Counter(repair_category(json.loads(p.read_text())) for p in (RES / c).glob("*/rep*/verdict.json")) for c in ["B0", "R1", "R2", "R3", "R3F", "B0S", "R3S"] if (RES / c).exists()}
    cats = ["fully correct", "vulnerability remains", "vulnerability removed but behaviour broken", "does not compile", "edit could not be applied (format/match)", "model call failed"]
    for cat in cats: L.append(f"| {cat} | " + " | ".join(str(counts.get(c, {}).get(cat, 0)) for c in ["B0", "R1", "R2", "R3", "R3F", "B0S", "R3S"]) + " |")
    L += ["", "Which cases fail most (any config):", ""]
    bad = collections.Counter()
    for c in counts:
        for p in (RES / c).glob("*/rep*/verdict.json"):
            v = json.loads(p.read_text())
            if not v["fully_correct"]: bad[(v["case"], repair_category(v))] += 1
    for (case, cat), n in bad.most_common(10): L.append(f"- {case}: {cat} ({n} runs)")
    out = "\n".join(L) + "\n"; (RES / "failure_analysis.md").write_text(out); print(out)
if __name__ == "__main__": main()
