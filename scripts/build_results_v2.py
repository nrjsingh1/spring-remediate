"""Build results_v2/ = a copy of results/ (without llm_cache) in which ONLY the outcomes rescored by pipeline/rescore.py are replaced, each carrying a 'rescored' field with the
original values and the source. results/ is never modified. Analysis tools read results_v2 when SR_RESULTS=results_v2. Usage: uv run python scripts/build_results_v2.py"""
import json, pathlib, shutil
ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC, DST, RS = ROOT / "results", ROOT / "results_v2", ROOT / "results_rescore"
if DST.exists(): shutil.rmtree(DST)
shutil.copytree(SRC, DST, ignore=shutil.ignore_patterns("llm_cache", "llm_log.jsonl"))
note = "Rescored under the corrected CWE-22 case 04 security test (see results_rescore/); original record in results/ is unchanged."
n = 0
for rec in json.loads((RS / "rescored_records.json").read_text()):
    case, rep = rec["case"], rec["rep"]
    if rec["kind"] == "single":
        p = DST / rec["config"] / case / f"rep{rep}" / "verdict.json"; v = json.loads(p.read_text()); new = rec["new"]
        v["rescored"] = {"old": rec["old"], "note": note, "source": f"results_rescore/single/{rec['config']}/{case}/rep{rep}"}
        for k in ("build_ok", "security_pass", "functional_pass", "fully_correct"): v[k] = new[k]
    elif rec["kind"] == "R3F-replay":
        p = DST / "R3F" / case / f"rep{rep}" / "verdict.json"; v = json.loads(p.read_text()); att = rec["new"]["attempts"]
        v["rescored"] = {"old": {"attempts_used": rec["old"]["attempts_used"], "fully_correct": rec["old"]["fully_correct"], "attempts": rec["old"]["attempts"]},
                         "note": note + " Replayed from the saved attempt replies (stop at first success); replies after the first were generated from feedback under the old test.",
                         "source": f"results_rescore/R3F/{case}/rep{rep}"}
        v["attempts"] = [{"try": a["try"], "edit_applied": a["edit_applied"], "build_ok": a["build_ok"], "security_pass": a["security_pass"], "functional_pass": a["functional_pass"], "fully_correct": a["fully_correct"]} for a in att]
        last = att[-1]; v["attempts_used"] = len(att)
        for k in ("build_ok", "security_pass", "functional_pass", "fully_correct", "edit_applied"): v[k] = last[k]
    elif rec["kind"] == "E2E":
        p = DST / "E2E_D3_R3" / case / f"rep{rep}" / "e2e.json"; v = json.loads(p.read_text()); new = rec["new"]
        v["rescored"] = {"old": rec["old"], "note": note, "source": f"results_rescore/E2E_D3_R3/{case}/rep{rep}"}
        v["fixed"] = bool(new["fixed"]); v["tp_result"] = {k: new[k] for k in ("build_ok", "security_pass", "functional_pass", "tests_seen")}
    p.write_text(json.dumps(v, indent=1) + "\n"); n += 1
print("rescored outcomes written:", n)
# recompute the end-to-end summaries from the corrected records (the copied summary.md files are stale)
import os, sys
os.environ["SR_RESULTS"] = "results_v2"; sys.path.insert(0, str(ROOT))
from pipeline import endtoend
for det, rid in (("D3", "R3"), ("D0", "B0"), ("D3", "B0")):
    if (DST / f"E2E_{det}_{rid}").exists(): endtoend.summary(det, rid)
assert (DST / "E2E_D3_R3/summary.md").exists(), "corrected end-to-end summary missing"
