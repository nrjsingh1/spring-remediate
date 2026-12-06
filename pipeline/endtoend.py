"""RQ3 end to end: detection findings -> repair -> tests. Usage: uv run python -m pipeline.endtoend <detect: D0|D1|D2|D3> <repair config.yaml> <case-id|dev|heldout|all> [--repeats N]
For each case and repeat: take the detector's findings on the vulnerable version; the finding that hits the label is repaired from the detected location
(a missed vulnerability counts as not fixed); every other finding (false alarm) is repaired too, and its patch is run through the functional tests to see
whether it broke something. Output: results/E2E_<detect>_<repair>/<case>/rep<k>/e2e.json ; summary: uv run python -m pipeline.endtoend --summary <detect> <repair id>"""
import json, pathlib, sys, tempfile, yaml
from concurrent.futures import ThreadPoolExecutor
from pipeline import llm, repair

ROOT = pathlib.Path(__file__).resolve().parent.parent
import os as _os
RES = ROOT / _os.environ.get("SR_RESULTS", "results")   # results folder; SR_RESULTS=results_v2 reads the corrected verdicts
WEAK = {89: "SQL injection", 22: "Path traversal", 79: "Cross-site scripting", 918: "Server-side request forgery", 502: "Unsafe deserialization", 611: "XML external entity", 352: "CSRF protection disabled", 200: "Information exposure (actuator/configuration)"}
MAX_FP = 4   # at most this many false-alarm patches per case and repeat (cost guard)

def findings_for(detect, case, rep):
    if detect == "D0":
        d = json.loads((RES / "d0" / f"{case}.json").read_text())
        return [{"file": x["file"], "start": x["start"], "end": x["end"], "cwe": x["cwe"][0], "method": ""} for x in d["vulnerable"]]
    return json.loads((RES / detect / case / f"rep{rep}" / "findings.json").read_text())["vulnerable"]

def hit(f, lab): return f["file"] == lab["file"] and ((f["start"] <= lab["end_line"] and f["end"] >= lab["start_line"]) or (f.get("method") and f["method"].lower() == lab["method"].lower()))

def run_one(detect, cfg, case_dir, rep):
    c = yaml.safe_load((case_dir / "case.yaml").read_text()); lab = json.loads((case_dir / "labels.json").read_text())["vulnerabilities"][0]
    out = RES / f"E2E_{detect}_{cfg['id']}" / c["id"] / f"rep{rep}"; out.mkdir(parents=True, exist_ok=True)
    if (out / "e2e.json").exists(): return json.loads((out / "e2e.json").read_text())
    fs = findings_for(detect, c["id"], rep); tps = [f for f in fs if hit(f, lab)]; fps = [f for f in fs if not hit(f, lab)][:MAX_FP]
    r = {"case": c["id"], "cwe": c["cwe"], "detect": detect, "repair": cfg["id"], "rep": rep, "findings": len(fs), "detected": bool(tps), "fixed": False, "fp_patches": 0, "fp_broke": 0, "fp_unapplied": 0}
    def attempt(f, tag):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            w = repair.build_tree(case_dir, c, tmp)
            c2 = {"weakness": WEAK[f["cwe"]], "cwe": f"CWE-{f['cwe']}"}; lab2 = {"file": f["file"], "start_line": f["start"], "end_line": f["end"], "method": f.get("method") or "(location given by the detector)"}
            prompt, _ = repair.build_prompt(cfg, c2, lab2, w)
            resp = llm.call(prompt, repair.SYSTEM, cfg["model"], cfg["temperature"], rep, tag=tag)
            ok, msg = repair.apply_edits(w, f["file"], resp["text"])
            if not ok: return None
            res, _ = repair.run_tests(w, case_dir, c); return res
    if tps:
        res = attempt(tps[0], f"E2E/{detect}/{cfg['id']}/{c['id']}/rep{rep}/tp")
        r["fixed"] = bool(res and res["build_ok"] and res["security_pass"] and res["functional_pass"]); r["tp_result"] = res
    for i, f in enumerate(fps):
        res = attempt(f, f"E2E/{detect}/{cfg['id']}/{c['id']}/rep{rep}/fp{i}"); r["fp_patches"] += 1
        if res is None: r["fp_unapplied"] += 1
        elif not (res["build_ok"] and res["functional_pass"]): r["fp_broke"] += 1
    (out / "e2e.json").write_text(json.dumps(r, indent=1) + "\n"); return r

def summary(detect, rid):
    rows = [json.loads(p.read_text()) for p in sorted((RES / f"E2E_{detect}_{rid}").glob("*/rep*/e2e.json"))]
    split = json.loads((ROOT / "benchmark/split.json").read_text()); L = [f"# End to end: {detect} then {rid}", "", "| Set | Runs | Detected | Fixed end to end | Fixed given detected | False-alarm patches | ...that broke tests |", "|---|---|---|---|---|---|---|"]
    for name, ids in (("all", None), ("dev", split["dev"]), ("held-out", split["heldout"])):
        rs = [r for r in rows if ids is None or r["case"] in ids]
        if not rs: continue
        det = sum(r["detected"] for r in rs); fx = sum(r["fixed"] for r in rs)
        L.append(f"| {name} | {len(rs)} | {det/len(rs):.2f} | {fx/len(rs):.2f} | {fx/det if det else 0:.2f} | {sum(r['fp_patches'] for r in rs)} | {sum(r['fp_broke'] for r in rs)} |")
    out = "\n".join(L) + "\n"; (RES / f"E2E_{detect}_{rid}" / "summary.md").write_text(out); print(out)

if __name__ == "__main__":
    if sys.argv[1] == "--summary": summary(sys.argv[2], sys.argv[3]); sys.exit()
    detect = sys.argv[1]; cfg = yaml.safe_load(open(sys.argv[2])); which = sys.argv[3]
    reps = int(sys.argv[sys.argv.index("--repeats") + 1]) if "--repeats" in sys.argv else (1 if detect == "D0" else cfg["repeats"])
    split = json.loads((ROOT / "benchmark/split.json").read_text()); ids = split["dev"] if which == "dev" else split["heldout"] if which == "heldout" else None
    dirs = [d for d in sorted((ROOT / "benchmark/cases").iterdir()) if d.is_dir() and ((ids is None and (which == "all" or d.name == which)) or (ids and d.name in ids))]
    with ThreadPoolExecutor(3) as ex: rs = list(ex.map(lambda t: run_one(detect, cfg, *t), [(d, r) for d in dirs for r in range(reps)]))
    summary(detect, cfg["id"])
