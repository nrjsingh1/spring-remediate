"""Score detection configs against labels. Usage: uv run python -m eval.detection_metrics
Hit = a finding in the labeled file whose lines overlap the label OR whose method equals the label's method. Type correct = hit with the same CWE.
Extra findings (not hits) are false positives. Findings in the fixed version are false alarms on fixed code. Mean over repeats.
Writes results/detection_summary.md."""
import json, pathlib, statistics
ROOT = pathlib.Path(__file__).resolve().parent.parent
import os as _os
RES = ROOT / _os.environ.get("SR_RESULTS", "results")   # results folder; SR_RESULTS=results_v2 reads the corrected verdicts
split = json.loads((ROOT / "benchmark/split.json").read_text())

def score_run(r):
    lab = json.loads((ROOT / "benchmark/cases" / r["case"] / "labels.json").read_text())["vulnerabilities"]
    def hit(f, l): return f["file"] == l["file"] and ((f["start"] <= l["end_line"] and f["end"] >= l["start_line"]) or (f.get("method") and f["method"].lower() == l["method"].lower()))
    cw = lambda l: int(l["cwe"].split("-")[1])
    found = sum(any(hit(f, l) for f in r["vulnerable"]) for l in lab)
    typed = sum(any(hit(f, l) and f["cwe"] == cw(l) for f in r["vulnerable"]) for l in lab)
    matched = sum(any(hit(f, l) for l in lab) for f in r["vulnerable"])
    return {"case": r["case"], "cwe": r["cwe"], "labels": len(lab), "found": found, "typed": typed, "fp": len(r["vulnerable"]) - matched,
            "fixed_findings": len(r["fixed"]), "calls": r.get("calls", 0), "pt": r.get("prompt_tokens", 0), "ot": r.get("output_tokens", 0)}

def d0_runs():
    for f in sorted((RES / "d0").glob("A-*.json")):
        d = json.loads(f.read_text())
        conv = lambda L: [{"file": x["file"], "start": x["start"], "end": x["end"], "cwe": x["cwe"][0], "method": ""} for x in L]
        yield {"case": d["case"], "cwe": d["cwe"], "rep": 0, "vulnerable": conv(d["vulnerable"]), "fixed": conv(d["fixed"])}

def runs(cfg):
    if cfg == "D0": return list(d0_runs())
    return [json.loads(p.read_text()) for p in sorted((RES / cfg).glob("*/rep*/findings.json"))]

def agg(rows):
    """micro precision/recall/F1 per repeat, then mean over repeats"""
    reps = sorted({r["rep"] for r in rows}); P, R, F, T, FF = [], [], [], [], []
    for k in reps:
        s = [score_run(r) for r in rows if r["rep"] == k]
        tp = sum(x["found"] for x in s); lab = sum(x["labels"] for x in s); fp = sum(x["fp"] for x in s)
        p = tp / (tp + fp) if tp + fp else 0.0; rc = tp / lab if lab else 0.0
        P.append(p); R.append(rc); F.append(2 * p * rc / (p + rc) if p + rc else 0.0); T.append(sum(x["typed"] for x in s) / lab if lab else 0); FF.append(sum(x["fixed_findings"] for x in s) / len(s))
    m = lambda v: statistics.mean(v) if v else float("nan")
    return len({r["case"] for r in rows}), len(reps), m(P), m(R), m(F), m(T), m(FF)

def main():
    cfgs = [c for c in ("D0", "D1", "D2", "D3", "D3S") if runs(c)]
    L = ["# Detection results (Track A)", "", "Mean over repeats (D0 has one run). Precision/recall/F1 are micro-averaged over cases. 'Type acc.' = share of labels found with the right CWE. 'Fixed-code findings' = mean findings per case on the fixed version.", ""]
    for title, ids in (("All 40 cases", None), ("Dev (12)", split["dev"]), ("Held-out (28)", split["heldout"])):
        L += [f"## {title}", "", "| Config | Cases | Repeats | Precision | Recall | F1 | Type acc. | Fixed-code findings | LLM calls | Prompt tokens |", "|---|---|---|---|---|---|---|---|---|---|"]
        for c in cfgs:
            rows = [r for r in runs(c) if ids is None or r["case"] in ids]
            n, reps, p, rc, f1, t, ff = agg(rows)
            calls = sum(r.get("calls", 0) for r in rows); pt = sum(r.get("prompt_tokens", 0) for r in rows)
            L.append(f"| {c} | {n} | {reps} | {p:.2f} | {rc:.2f} | {f1:.2f} | {t:.2f} | {ff:.2f} | {calls or '-'} | {pt or '-'} |")
        L.append("")
    L += ["## Recall by weakness type (all 40 cases)", "", "| Config | " + " | ".join(f"CWE-{n}" for n in (89, 22, 79, 918, 502, 611, 352, 200)) + " |", "|---|" + "---|" * 8]
    for c in cfgs:
        rows = runs(c); cells = []
        for n in (89, 22, 79, 918, 502, 611, 352, 200):
            sub = [r for r in rows if r["cwe"] == f"CWE-{n}"]; cells.append(f"{agg(sub)[3]:.2f}")
        L.append(f"| {c} | " + " | ".join(cells) + " |")
    out = "\n".join(L) + "\n"; (RES / "detection_summary.md").write_text(out); print(out)

if __name__ == "__main__": main()
