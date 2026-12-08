"""Execution matrix: what was run for each configuration, counted from the result folders (not typed). Writes results/execution_matrix.md and report/execution_matrix_rows.tex.
Usage: uv run python scripts/make_execution_matrix.py"""
import glob, json, pathlib
ROOT = pathlib.Path(__file__).resolve().parent.parent
split = json.loads((ROOT / "benchmark/split.json").read_text()); held = set(split["heldout"])
def vcount(root, pattern):
    files = glob.glob(str(ROOT / root / pattern)); cases = set(); reps = set(); ho = 0
    for f in files:
        p = pathlib.Path(f); case = p.parent.parent.name; cases.add(case); reps.add(p.parent.name)
        ho += case in held
    return len(files), len(cases), len(reps), ho
rows = []
def add(name, root, pattern, model, retrieval, cap, note):
    n, c, r, h = vcount(root, pattern); rows.append((name, c, r, n, h, model, retrieval, cap, note, root))
add("D0 Semgrep", "results/d0", "A-*.json", "none", "none", "1 scan", "40 files, one scan per case; case = file name")
rows[-1] = ("D0 Semgrep", len(glob.glob(str(ROOT / "results/d0/A-*.json"))), 1, len(glob.glob(str(ROOT / "results/d0/A-*.json"))), len(held), "none", "none", "1 scan", "one scan per case", "results/d0")
for c, m, ret, note in (("D1", "cheap", "none", "LLM per file"), ("D2", "cheap", "guidelines (no CWE filter)", "LLM per file"), ("D3", "cheap", "guidelines (CWE filter in confirmation; none in sweep)", "Semgrep candidates + sweep"), ("D3S", "strong", "as D3", "held-out only")):
    add(c, f"results/{c}", "*/rep*/findings.json", m, ret, "1 pass per file", note)
for c, m, ret, cap, note in (("B0", "cheap", "none", "1", "true location given"), ("R1", "cheap", "guidelines", "1", "up to 3 guideline chunks"), ("R2", "cheap", "real patches", "1", "up to 2 diffs"), ("R3", "cheap", "both", "1", "up to 3 + 2 chunks"),
                              ("R3F", "cheap", "both", "up to 3 (feedback)", "held-out only; one run = one episode"), ("B0S", "strong", "none", "1", "held-out only"), ("R3S", "strong", "both", "1", "held-out only")):
    add(c, f"results/{c}", "*/rep*/verdict.json", m, ret, cap, note)
for c, ret in (("B0L", "none"), ("R1L", "guidelines"), ("R2L", "real patches"), ("R3L", "both")):
    add(c, f"results/{c}", "*/rep*/verdict.json", "local 7B", ret, "1", "held-out; pre-registered" + ("; plus 2 dev pilot runs" if c == "B0L" else ""))
for d, r, rep, note in (("E2E_D3_R3", "D3 then R3", "cheap", "label-assisted routing"), ("E2E_D0_B0", "D0 then B0", "cheap", "label-assisted routing"), ("E2E_D3_B0", "D3 then B0", "cheap", "run after the audit; same D3 findings")):
    add(r, f"results/{d}", "*/rep*/e2e.json", rep, {"E2E_D3_R3": "D3: guidelines (detection); R3: both (repair)", "E2E_D0_B0": "none", "E2E_D3_B0": "D3: guidelines (detection); none in repair"}[d], "1", note)
for c, m, ret, note in (("B1", "none", "none", "rule-based, 10 cases, one run"), ("BB0", "cheap", "none", "Track B, LLM edit of pom.xml"), ("BR1", "cheap", "dependency docs (3 chunks)", "Track B, chosen after BB0 failures")):
    add(c, f"results/{c}", "*/rep*/verdict.json", m, ret, "1", note)
md = ["# Execution matrix (counted from the result folders)", "", "| Config | Cases | Repeats | Runs (records) | of which held-out | Model | Retrieval | Attempts per run | Note | Folder |", "|---|---|---|---|---|---|---|---|---|---|"]
tex = []
for r in rows:
    md.append("| " + " | ".join(str(x) for x in r) + " |")
    tex.append(f"{r[0]} & {r[1]} & {r[2]} & {r[3]} & {r[5]} & {r[6]} & {r[7]} & {r[8]}\\\\".replace("_", "\\_").replace("&  &", "& &"))
(ROOT / "results/execution_matrix.md").write_text("\n".join(md) + "\n"); (ROOT / "report/execution_matrix_rows.tex").write_text("\n".join(tex) + "\n"); print("\n".join(md))
