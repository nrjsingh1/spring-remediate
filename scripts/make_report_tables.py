"""Assemble every results table into report/results_tables.md (run after any experiment). Usage: uv run python scripts/make_report_tables.py"""
import pathlib, subprocess, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
import os as _os
RES = ROOT / _os.environ.get("SR_RESULTS", "results")   # results folder; SR_RESULTS=results_v2 reads the corrected verdicts
if "SR_RESULTS" not in _os.environ: print("WARNING: SR_RESULTS is not set, so this uses the ORIGINAL scoring in results/ (before the CWE-22-04 test correction). For the corrected scoring run scripts/rebuild_corrected_report.sh.", file=__import__("sys").stderr)
def run(*a): return subprocess.run([sys.executable, "-m", *a], cwd=ROOT, capture_output=True, text=True).stdout
out = ["# Results tables (generated; do not edit by hand)", ""]
out.append(run("eval.detection_metrics"))
for which in ("dev", "heldout"):
    for cfg in ("B0", "R1", "R2", "R3", "R3F", "B0S", "R3S", "B0L", "R1L", "R2L", "R3L"):
        if (RES / cfg).exists(): out.append(run("eval.repair_metrics", cfg, which))
    out.append(f"## Paired comparisons on {which}\n")
    for a, b in (("B0", "R1"), ("B0", "R2"), ("B0", "R3"), ("R1", "R3"), ("R3", "R3F"), ("B0", "R3F"), ("R1", "R3F"), ("B0", "B0S"), ("R3", "R3S"), ("B0S", "R3S"), ("R3F", "R3S"), ("B0L", "R3L"), ("B0L", "R1L"), ("B0L", "R2L"), ("R1L", "R3L")):
        if (RES / a).exists() and (RES / b).exists():
            r = run("eval.stats", a, b, which).strip()
            if r: out.append("- " + r)
    out.append("")
for p in sorted(RES.glob("E2E_*/summary.md")): out.append(p.read_text())
import json
out.append("# Track B (10 dependency cases; B1 rule-based bump, 1 run; BB0 LLM edit of pom.xml, BR1 the same plus retrieved dependency guidance; 3 repeats each)\n")
out.append("| Case | B1 fully correct | BB0 (mean of 3) | BR1 (mean of 3) | B1 note | BB0 main failure | BR1 main failure |\n|---|---|---|---|---|---|---|")
def tb(cfg):
    d = {}
    for q in (RES / cfg).glob("*/rep*/verdict.json"): v = json.loads(q.read_text()); d.setdefault(v["case"], []).append(v)
    return d
b1, bb0, br1 = tb("B1"), tb("BB0"), tb("BR1")
def why(v):
    if not v.get("edit_applied"): return "edit not applied"
    if not v.get("build_ok"): return "build error"
    if not v.get("tests_pass"): return "tests fail"
    if v.get("new_high_critical"): return "new HIGH/CRITICAL CVE"
    if v.get("targets_removed") != v.get("targets_total"): return "target CVE remains"
    return ""
for c in sorted(b1):
    r1, rs = b1[c], bb0.get(c, []); fails = [why(v) for v in rs if not v["fully_correct"]]
    note = "; ".join(sorted({why(v) for v in r1 if not v["fully_correct"]}))
    rr = br1.get(c, []); f2 = [why(v) for v in rr if not v["fully_correct"]]
    out.append(f"| {c} | {sum(v['fully_correct'] for v in r1)}/{len(r1)} | {sum(v['fully_correct'] for v in rs)/max(1,len(rs)):.2f} | {sum(v['fully_correct'] for v in rr)/max(1,len(rr)):.2f} | {note} | {', '.join(sorted(set(fails)))} | {', '.join(sorted(set(f2)))} |")
out.append(f"\nMean over cases: B1 {sum(v['fully_correct'] for r in b1.values() for v in r)/sum(len(r) for r in b1.values()):.2f}, BB0 {sum(v['fully_correct'] for r in bb0.values() for v in r)/sum(len(r) for r in bb0.values()):.2f}, BR1 {sum(v['fully_correct'] for r in br1.values() for v in r)/max(1,sum(len(r) for r in br1.values())):.2f}\n")
for a_, b_ in (("BB0", "BR1"), ("B1", "BR1"), ("B1", "BB0")):
    out.append("- " + run("eval.stats", a_, b_, "all").strip())
out.append("")
out.append(run("eval.failures"))
(ROOT / "report").mkdir(exist_ok=True); (ROOT / "report/results_tables.md").write_text("\n".join(out)); print("wrote report/results_tables.md")
