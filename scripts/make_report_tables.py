"""Assemble every results table into report/results_tables.md (run after any experiment). Usage: uv run python scripts/make_report_tables.py"""
import pathlib, subprocess, sys
ROOT = pathlib.Path(__file__).resolve().parent.parent
def run(*a): return subprocess.run([sys.executable, "-m", *a], cwd=ROOT, capture_output=True, text=True).stdout
out = ["# Results tables (generated; do not edit by hand)", ""]
out.append(run("eval.detection_metrics"))
for which in ("dev", "heldout"):
    for cfg in ("B0", "R1", "R2", "R3", "R3F"):
        if (ROOT / "results" / cfg).exists(): out.append(run("eval.repair_metrics", cfg, which))
    out.append(f"## Paired comparisons on {which}\n")
    for a, b in (("B0", "R1"), ("B0", "R2"), ("B0", "R3"), ("R1", "R3"), ("R3", "R3F")):
        if (ROOT / "results" / a).exists() and (ROOT / "results" / b).exists(): out.append("- " + run("eval.stats", a, b, which).strip())
    out.append("")
for p in sorted((ROOT / "results").glob("E2E_*/summary.md")): out.append(p.read_text())
out.append(run("eval.failures"))
(ROOT / "report").mkdir(exist_ok=True); (ROOT / "report/results_tables.md").write_text("\n".join(out)); print("wrote report/results_tables.md")
