"""Re-score outcomes affected by the corrected CWE-22 case 04 security test, WITHOUT any API call (SR_NO_API=1; a cache miss is reported as 'not reproducible').
Original results are never modified; revised records go to results_rescore/. Usage: uv run python -m pipeline.rescore
Affected outcomes: single-attempt repairs of A-cwe22-petclinic-ms-04 (B0, R1, R2, R3, B0S, R3S), R3+F episodes (replayed from the saved attempt replies,
stopping at the first success), and D3->R3 end-to-end runs (edit rebuilt from the cached response)."""
import os, sys, json, pathlib, time, tempfile, yaml
os.environ["SR_NO_API"] = "1"
from pipeline import repair, llm
from pipeline import endtoend

ROOT = pathlib.Path(__file__).resolve().parent.parent
CASE = "A-cwe22-petclinic-ms-04"; case_dir = ROOT / "benchmark/cases" / CASE
c = yaml.safe_load((case_dir / "case.yaml").read_text()); lab = json.loads((case_dir / "labels.json").read_text())["vulnerabilities"][0]
OUT = ROOT / "results_rescore"
ok_all = lambda r: bool(r["build_ok"] and r["security_pass"] and r["functional_pass"])

def apply_and_test(response_text, file_rel, logpath):
    t0 = time.time()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        w = repair.build_tree(case_dir, c, tmp)
        applied, msg = repair.apply_edits(w, file_rel, response_text)
        if not applied: return {"edit_applied": False, "edit_message": msg, "fully_correct": False, "seconds": round(time.time() - t0, 1)}
        res, log = repair.run_tests(w, case_dir, c); logpath.parent.mkdir(parents=True, exist_ok=True); logpath.write_text(log)
        return {"edit_applied": True, "edit_message": msg, **res, "fully_correct": ok_all(res), "seconds": round(time.time() - t0, 1)}

def old(path): return json.loads(path.read_text())
rows = []

# 1. single-attempt repairs
for cfg in ("B0", "R1", "R2", "R3", "B0S", "R3S"):
    for rep in range(3):
        d = ROOT / "results" / cfg / CASE / f"rep{rep}"
        if not (d / "verdict.json").exists(): continue
        o = old(d / "verdict.json"); out = OUT / "single" / cfg / CASE / f"rep{rep}"
        n = apply_and_test((d / "response.txt").read_text(), lab["file"], out / "test_output_full.log")
        rec = {"kind": "single", "config": cfg, "case": CASE, "rep": rep, "old": {k: o.get(k) for k in ("security_pass", "functional_pass", "fully_correct")}, "new": n,
               "source": "original saved response.txt"}
        out.mkdir(parents=True, exist_ok=True); (out / "verdict_rescored.json").write_text(json.dumps(rec, indent=1) + "\n"); rows.append(rec); print(cfg, rep, "old", o.get("fully_correct"), "new", n["fully_correct"], flush=True)

# 2. R3+F episodes: replay the saved attempt replies under the corrected oracle, stop at the first success
for rep in range(3):
    d = ROOT / "results/R3F" / CASE / f"rep{rep}"
    if not (d / "verdict.json").exists(): continue
    o = old(d / "verdict.json"); out = OUT / "R3F" / CASE / f"rep{rep}"; attempts = []; success_at = None
    for k in range(len(o["attempts"])):
        f = d / f"response_try{k}.txt"
        if not f.exists(): attempts.append({"try": k, "status": "not reproducible: reply file missing"}); break
        n = apply_and_test(f.read_text(), lab["file"], out / f"test_output_try{k}.log"); n["try"] = k; attempts.append(n)
        if n["fully_correct"]: success_at = k; break
    rec = {"kind": "R3F-replay", "config": "R3F", "case": CASE, "rep": rep,
           "old": {"attempts_used": o["attempts_used"], "fully_correct": o["fully_correct"], "attempts": o["attempts"]},
           "new": {"attempts_replayed": len(attempts), "fully_correct": success_at is not None, "success_at_try": success_at, "attempts": attempts},
           "note": "attempts after the first were generated from feedback produced under the OLD test; this is a rescoring of a historical episode, not a fresh experiment"}
    out.mkdir(parents=True, exist_ok=True); (out / "replay.json").write_text(json.dumps(rec, indent=1) + "\n"); rows.append(rec)
    print("R3F", rep, "old", o["fully_correct"], "new", rec["new"]["fully_correct"], "at", success_at, flush=True)

# 3. D3 -> R3 end to end: rebuild the exact prompt, read the response from the cache (no API)
cfg = yaml.safe_load(open(ROOT / "configs/r3.yaml"))
for rep in range(3):
    p = ROOT / "results/E2E_D3_R3" / CASE / f"rep{rep}" / "e2e.json"
    if not p.exists(): continue
    o = old(p); out = OUT / "E2E_D3_R3" / CASE / f"rep{rep}"
    fs = endtoend.findings_for("D3", CASE, rep); tps = [f for f in fs if endtoend.hit(f, lab)]
    rec = {"kind": "E2E", "config": "D3->R3", "case": CASE, "rep": rep, "old": {"detected": o["detected"], "fixed": o["fixed"]}}
    if not tps: rec["new"] = {"detected": False, "fixed": False}
    else:
        f = tps[0]
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            w = repair.build_tree(case_dir, c, tmp)
            c2 = {"weakness": endtoend.WEAK[f["cwe"]], "cwe": f"CWE-{f['cwe']}"}; lab2 = {"file": f["file"], "start_line": f["start"], "end_line": f["end"], "method": f.get("method") or "(location given by the detector)"}
            prompt, _ = repair.build_prompt(cfg, c2, lab2, w)
        try: resp = llm.call(prompt, repair.SYSTEM, cfg["model"], cfg["temperature"], rep, tag="rescore")
        except RuntimeError as e: rec["new"] = {"detected": True, "fixed": None, "status": f"not reproducible: {e}"}; resp = None
        if resp:
            n = apply_and_test(resp["text"], f["file"], out / "test_output_full.log"); rec["new"] = {"detected": True, "fixed": n["fully_correct"], **n}
    out.mkdir(parents=True, exist_ok=True); (out / "e2e_rescored.json").write_text(json.dumps(rec, indent=1) + "\n"); rows.append(rec); print("E2E", rep, rec["old"], rec["new"].get("fixed"), flush=True)

(OUT / "rescored_records.json").write_text(json.dumps(rows, indent=1) + "\n"); print("done", len(rows), "outcomes")
