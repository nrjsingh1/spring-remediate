"""Repair harness. For one case and one config: build the vulnerable app, ask the model for edits to the located file,
apply them, run the security + functional tests offline in Docker, and record a verdict.
Usage: uv run python -m pipeline.repair <config.yaml> <case-id|dev|heldout|all> [--repeats N]
Output: results/<config>/<case>/rep<k>/{prompt.txt,response.txt,model.patch,verdict.json}"""
import json, os, pathlib, re, subprocess, sys, tempfile, yaml
from concurrent.futures import ThreadPoolExecutor
from pipeline import llm
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "scripts"))

ROOT = pathlib.Path(__file__).resolve().parent.parent
COMMIT = {a["name"]: a["commit"] for a in yaml.safe_load((ROOT / "benchmark/base-apps.yaml").read_text())["apps"]}
SYSTEM = "You are a senior Java security engineer fixing a vulnerability in a Spring Boot 4 (Java 17) microservice. Be precise and minimal."
FORMAT = """Reply with one or more edit blocks and nothing else. Each block must look exactly like this:

<<<<<<< SEARCH
exact lines to replace, copied from the file
=======
replacement lines
>>>>>>> REPLACE

Rules: SEARCH text must match the file exactly (including indentation) and occur exactly once. Edit only this file. Do not edit tests. Keep the behaviour for valid input unchanged."""

def sh(cmd, cwd, check=True):
    return subprocess.run(cmd, cwd=cwd, check=check, capture_output=True, text=True)

def build_tree(case_dir, c, tmp):
    w = pathlib.Path(tmp) / "app"; w.mkdir()
    subprocess.run(f"git -C '{ROOT}/benchmark/base-apps/{c['base_app']}' archive {COMMIT[c['base_app']]} | tar -x -C '{w}'", shell=True, check=True)
    sh(["git", "init", "-q"], w); sh(["git", "add", "-A"], w)
    sh(["git", "-c", "user.email=sr@local", "-c", "user.name=sr", "commit", "-qm", "base"], w)
    sh(["git", "apply", str(case_dir / "vulnerable.patch")], w)
    sh(["git", "add", "-A"], w); sh(["git", "-c", "user.email=sr@local", "-c", "user.name=sr", "commit", "-qm", "vuln"], w)
    return w

def b0_prompt(c, lab, w):
    code = (w / lab["file"]).read_text()
    numbered = "\n".join(f"{i:4d} | {l}" for i, l in enumerate(code.splitlines(), 1))
    return f"""Vulnerability: {c['weakness']} ({c['cwe']})
File: {lab['file']}
Vulnerable lines: {lab['start_line']} to {lab['end_line']} (method/area: {lab['method']})

File content (the line numbers and the | separator on the left are not part of the file):
{numbered}

Fix the vulnerability.

{FORMAT}"""

def build_prompt(cfg, c, lab, w):
    """B0 prompt, plus retrieved reference material when cfg['retrieval'] is guidelines | patches | both. Returns (prompt, retrieved)."""
    base = b0_prompt(c, lab, w); mode = cfg.get("retrieval", "none")
    if mode == "none": return base, []
    from pipeline import retrieve
    code = (w / lab["file"]).read_text().splitlines()
    snippet = "\n".join(code[max(0, lab["start_line"] - 3): lab["end_line"] + 2])
    query = f"{c['weakness']} {c['cwe']} Spring Boot Java fix\n{snippet}"; n = int(c["cwe"].split("-")[1]); hits = []
    if mode in ("guidelines", "both"): hits += retrieve.retrieve(query, n, "guideline", cfg.get("k_guidelines", 3))
    if mode in ("patches", "both"): hits += retrieve.retrieve(query, n, "patch", cfg.get("k_patches", 2))
    if not hits: return base, []
    material = "\n\n".join(f"[{i}] ({h['source']})\n{h['text']}" for i, h in enumerate(hits, 1))
    block = f"Reference material retrieved for this weakness (it may not match this code exactly; use it only where relevant):\n\n{material}\n\nFix the vulnerability."
    return base.replace("Fix the vulnerability.", block, 1), [{k: h[k] for k in ("id", "title", "source", "distance")} for h in hits]

BLOCK = re.compile(r"<<<<<<< SEARCH\n(.*?)\n=======\n(.*?)\n?>>>>>>> REPLACE", re.S)

def _indent(line): return len(line) - len(line.lstrip(" "))

def apply_edits(w, rel, response):
    """Apply SEARCH/REPLACE blocks. Matching ignores leading/trailing whitespace on each line (models often shift indentation);
    the replacement is shifted by the same indentation difference. The matched block must still be unique."""
    blocks = BLOCK.findall(response)
    if not blocks: return False, "no edit blocks in the response"
    p = w / rel; lines = p.read_text().split("\n")
    for old, new in blocks:
        o = [l.strip() for l in old.split("\n")]; n = len(o)
        hits = [i for i in range(len(lines) - n + 1) if [l.strip() for l in lines[i:i + n]] == o]
        if len(hits) != 1: return False, f"SEARCH text occurs {len(hits)} times"
        i = hits[0]; delta = _indent(lines[i]) - _indent(old.split("\n")[0])
        rep = [(" " * delta + l if delta >= 0 else l[min(-delta, _indent(l)):]) if l.strip() else l for l in new.split("\n")]
        lines[i:i + n] = rep
    p.write_text("\n".join(lines)); return True, f"{len(blocks)} edit block(s) applied"

def run_tests(w, case_dir, c):
    for src in (case_dir / "tests").rglob("*"):
        if src.is_file():
            dst = w / c["module"] / src.relative_to(case_dir / "tests"); dst.parent.mkdir(parents=True, exist_ok=True); dst.write_bytes(src.read_bytes())
    sec = c["security_test"]["class"]; func = c["functional_tests"]
    names = ",".join(x.split(".")[-1] for x in [sec] + func)
    r = subprocess.run([str(ROOT / "scripts/mvn_in_docker.sh"), str(w), "-pl", c["module"], f"-Dtest={names}", "-Dsurefire.failIfNoSpecifiedTests=false", "test"],
                       cwd=ROOT, capture_output=True, text=True, env={**os.environ, "SR_OFFLINE": "1"})
    out = r.stdout + r.stderr
    per = {m.group(3): (int(m.group(1)), int(m.group(2))) for m in re.finditer(r"Tests run: \d+, Failures: (\d+), Errors: (\d+).*?-- in ([\w.$]+)", out)}
    per = {k: v for k, v in per.items()}
    compiled = "COMPILATION ERROR" not in out and ("Tests run:" in out or "BUILD SUCCESS" in out)
    def ok(cls): return cls in per and per[cls] == (0, 0)
    return {"build_ok": compiled, "security_pass": ok(sec), "functional_pass": all(ok(f) for f in func), "tests_seen": sorted(per)}, out

def new_scanner_findings(w, c, case_id):
    """In-scope Semgrep findings in the patched module that were not in the vulnerable version (same rule + file). Informational: not part of fully_correct."""
    import run_d0
    before = json.loads((ROOT / "results/d0" / f"{case_id}.json").read_text())["vulnerable"] if (ROOT / "results/d0" / f"{case_id}.json").exists() else []
    seen = {(x["rule"], x["file"]) for x in before}
    return [x["rule"] for x in run_d0.scan(w, c["module"]) if (x["rule"], x["file"]) not in seen]

def run_one(cfg, case_dir, rep):
    c = yaml.safe_load((case_dir / "case.yaml").read_text()); lab = json.loads((case_dir / "labels.json").read_text())["vulnerabilities"][0]
    out_dir = ROOT / "results" / cfg["id"] / c["id"] / f"rep{rep}"; out_dir.mkdir(parents=True, exist_ok=True)
    verdict = {"case": c["id"], "config": cfg["id"], "rep": rep, "cwe": c["cwe"], "fix_scope": c["fix_scope"]}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        w = build_tree(case_dir, c, tmp)
        prompt, retrieved = build_prompt(cfg, c, lab, w); verdict["retrieved"] = retrieved
        (out_dir / "prompt.txt").write_text(prompt)
        try:
            resp = llm.call(prompt, SYSTEM, cfg["model"], cfg["temperature"], rep, tag=f"{cfg['id']}/{c['id']}/rep{rep}")
        except RuntimeError as e:
            verdict.update({"error": str(e), "fully_correct": False}); (out_dir / "verdict.json").write_text(json.dumps(verdict, indent=1)); return verdict
        (out_dir / "response.txt").write_text(resp["text"])
        verdict["tokens"] = {"prompt": resp["usage"].get("promptTokenCount"), "output": resp["usage"].get("candidatesTokenCount"), "thoughts": resp["usage"].get("thoughtsTokenCount")}
        ok, msg = apply_edits(w, lab["file"], resp["text"]); verdict["edit_applied"] = ok; verdict["edit_message"] = msg
        if ok:
            sh(["git", "add", "-A"], w); (out_dir / "model.patch").write_text(sh(["git", "diff", "--cached"], w).stdout)
            res, log = run_tests(w, case_dir, c); verdict.update(res)
            if not (res["security_pass"] and res["functional_pass"]): (out_dir / "test_output.log").write_text(log[-6000:])
            if res["build_ok"]:
                try: verdict["new_scanner_findings"] = new_scanner_findings(w, c, c["id"])
                except Exception as e: verdict["new_scanner_findings"] = None; verdict["scanner_error"] = str(e)[:100]
        verdict["fully_correct"] = bool(ok and verdict.get("build_ok") and verdict.get("security_pass") and verdict.get("functional_pass"))
    (out_dir / "verdict.json").write_text(json.dumps(verdict, indent=1) + "\n"); return verdict

def failure_summary(ok, msg, res, log):
    if not ok: return f"The edit could not be applied: {msg}."
    errs = "\n".join(l for l in log.splitlines() if re.search(r"ERROR|FAIL|expected|Expected|Exception", l) and "ConfigServer" not in l)[-2500:]
    if not res["build_ok"]: return "The project does not compile. Output:\n" + errs
    if not res["security_pass"]: return "The vulnerability is still exploitable (the security test still fails). Output:\n" + errs
    return "A functional test fails: the fix broke existing behaviour. Output:\n" + errs

def run_loop(cfg, case_dir, rep):
    """R3+F: build, test and scan feedback, up to cfg['feedback'] attempts in total. The final attempt decides the verdict."""
    c = yaml.safe_load((case_dir / "case.yaml").read_text()); lab = json.loads((case_dir / "labels.json").read_text())["vulnerabilities"][0]
    out_dir = ROOT / "results" / cfg["id"] / c["id"] / f"rep{rep}"; out_dir.mkdir(parents=True, exist_ok=True)
    verdict = {"case": c["id"], "config": cfg["id"], "rep": rep, "cwe": c["cwe"], "fix_scope": c["fix_scope"], "attempts": []}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp0:
        prompt0, retrieved = build_prompt(cfg, c, lab, build_tree(case_dir, c, tmp0)); verdict["retrieved"] = retrieved
    prompt = prompt0; pt = ot = 0
    for k in range(cfg["feedback"]):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            w = build_tree(case_dir, c, tmp)
            try: resp = llm.call(prompt, SYSTEM, cfg["model"], cfg["temperature"], rep, tag=f"{cfg['id']}/{c['id']}/rep{rep}/try{k}")
            except RuntimeError as e: verdict.update({"error": str(e), "fully_correct": False}); break
            pt += resp["usage"].get("promptTokenCount") or 0; ot += resp["usage"].get("candidatesTokenCount") or 0
            (out_dir / f"response_try{k}.txt").write_text(resp["text"])
            ok, msg = apply_edits(w, lab["file"], resp["text"]); res, log = ({"build_ok": None, "security_pass": None, "functional_pass": None}, "")
            if ok:
                sh(["git", "add", "-A"], w); (out_dir / "model.patch").write_text(sh(["git", "diff", "--cached"], w).stdout); res, log = run_tests(w, case_dir, c)
            full = bool(ok and res["build_ok"] and res["security_pass"] and res["functional_pass"])
            verdict["attempts"].append({"try": k, "edit_applied": ok, "build_ok": res["build_ok"], "security_pass": res["security_pass"], "functional_pass": res["functional_pass"], "fully_correct": full})
            verdict.update(edit_applied=ok, edit_message=msg, build_ok=res["build_ok"], security_pass=res["security_pass"], functional_pass=res["functional_pass"], fully_correct=full)
            if full: break
            prompt = prompt0 + f"\n\nYour previous reply was:\n{resp['text']}\n\nIt did not work. {failure_summary(ok, msg, res, log)}\n\nReply again with corrected edit blocks. SEARCH text must match the ORIGINAL file shown above."
    verdict["attempts_used"] = len(verdict["attempts"]); verdict["tokens"] = {"prompt": pt, "output": ot}
    (out_dir / "verdict.json").write_text(json.dumps(verdict, indent=1) + "\n"); return verdict

if __name__ == "__main__":
    cfg = yaml.safe_load(open(sys.argv[1])); which = sys.argv[2]
    reps = int(sys.argv[sys.argv.index("--repeats") + 1]) if "--repeats" in sys.argv else cfg["repeats"]
    split = json.loads((ROOT / "benchmark/split.json").read_text())
    ids = split["dev"] if which == "dev" else split["heldout"] if which == "heldout" else None
    dirs = [d for d in sorted((ROOT / "benchmark/cases").iterdir()) if d.is_dir() and (ids is None and (which == "all" or d.name == which) or ids and d.name in ids)]
    tasks = [(d, r) for d in dirs for r in range(reps)]
    with ThreadPoolExecutor(3) as ex: vs = list(ex.map(lambda t: (run_loop if cfg.get('feedback') else run_one)(cfg, *t), tasks))
    for v in vs: print(v["case"].replace("-petclinic-ms", ""), v["rep"], "OK " if v["fully_correct"] else "no ", v.get("edit_message", v.get("error")), {k: v.get(k) for k in ("build_ok", "security_pass", "functional_pass")})
