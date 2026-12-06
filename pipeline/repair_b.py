"""Track B repair (vulnerable dependencies). Input to the repair step = the scanner findings (Trivy: package, version, CVE, fixed-in list) and pom.xml.
B0: LLM edits pom.xml (SEARCH/REPLACE), no retrieval. B1: rule-based bump (Dependabot-like): for each flagged package pin the smallest fixed version
of the same major line through <dependencyManagement>. Verification: online Maven `mvn test`, then Trivy on the rebuilt jar.
Fully correct = tests pass AND every target CVE is gone AND no new HIGH/CRITICAL CVE appears.
Usage: uv run python -m pipeline.repair_b <config.yaml> <case-id|all> [--repeats N]   (B1 needs no API)"""
import json, pathlib, re, subprocess, sys, tempfile, yaml
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "scripts"))
from trivy_scan import scan
from pipeline import llm
from pipeline.repair import apply_edits, FORMAT, SYSTEM
# BB0 and BR1 ran with the Track A SYSTEM prompt (Spring Boot 4) on a Spring Boot 2.7 app. SYSTEM_B2 is the corrected prompt; use it with `system: boot2` in a config for any new Track B run.
SYSTEM_B2 = SYSTEM.replace("Spring Boot 4 (Java 17) microservice", "Spring Boot 2.7 (Java 17) application")

ROOT = pathlib.Path(__file__).resolve().parent.parent
APP = {a["name"]: a for a in yaml.safe_load((ROOT / "benchmark/base-apps.yaml").read_text())["apps"]}["petclinic-boot2"]
BASE = json.loads((ROOT / "results/baseline/petclinic-boot2.trivy.json").read_text())
HI = ("HIGH", "CRITICAL")

def tree(tmp):
    w = pathlib.Path(tmp) / "app"; w.mkdir()
    subprocess.run(f"git -C '{ROOT}/benchmark/base-apps/petclinic-boot2' archive {APP['commit']} | tar -x -C '{w}'", shell=True, check=True)
    subprocess.run(["git", "init", "-q"], cwd=w, check=True); subprocess.run(["git", "add", "-A"], cwd=w, check=True)
    subprocess.run(["git", "-c", "user.email=sr@local", "-c", "user.name=sr", "commit", "-qm", "base"], cwd=w, check=True); return w

def vkey(v): return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v.split("RELEASE")[0].rstrip(".")))
def rule_based_edit(pkgs):
    picks = {}
    for x in BASE:
        if x["pkg"] not in pkgs or x["severity"] not in HI or not x["fixed"]: continue
        major = x["version"].split(".")[0]; cands = [f.strip() for f in x["fixed"].split(",") if f.strip().split(".")[0] == major and "M" not in f.split(".")[-1] and "rc" not in f.lower() and vkey(f.strip()) > vkey(x["version"])]   # never a downgrade
        if cands: picks[x["pkg"]] = max(picks.get(x["pkg"], "0"), min(cands, key=vkey), key=vkey)
    if not picks: return None
    deps = "".join(f"      <dependency>\n        <groupId>{p.split(':')[0]}</groupId>\n        <artifactId>{p.split(':')[1]}</artifactId>\n        <version>{v}</version>\n      </dependency>\n" for p, v in sorted(picks.items()))
    block = f"  <dependencyManagement>\n    <dependencies>\n{deps}    </dependencies>\n  </dependencyManagement>\n\n  <dependencies>\n"
    return [("pom.xml", "  <dependencies>\n", block)], picks

def reference(c, k):
    """Top-k dependency-guidance chunks (Track B knowledge base) for this case's scanner findings."""
    import chromadb
    col = chromadb.PersistentClient(path=str(ROOT / "kb/index")).get_collection("dependency_guidelines")
    q = "Fix vulnerable Maven dependencies in a Spring Boot 2.7 pom.xml: " + "; ".join(c["scanner_findings"])[:1500]
    r = col.query(query_texts=[q], n_results=k)
    return "\n\n".join(f"[{m['title']}]\n{d}" for m, d in zip(r["metadatas"][0], r["documents"][0]))

def prompt_b(c, pom, ref=None):
    findings = "\n".join(f"- {s}" for s in c["scanner_findings"])
    refblock = f"\nReference material (documentation on managing dependency versions; use it if it applies):\n{ref}\n" if ref else ""
    numbered = "\n".join(f"{i:4d} | {l}" for i, l in enumerate(pom.splitlines(), 1))
    return f"""A dependency scanner (Trivy) reports vulnerable libraries in this Spring Boot 2.7 application (Maven, built with JDK 17):
{findings}

File: pom.xml (the line numbers and the | separator are not part of the file)
{numbered}
{refblock}
Fix the vulnerable dependencies so that these CVEs are no longer reported, without breaking the build or the tests. Prefer the smallest safe change.

{FORMAT.replace('Edit only this file.', 'Edit only pom.xml.')}"""

def run_one(cfg, case_dir, rep):
    c = yaml.safe_load((case_dir / "case.yaml").read_text()); out = ROOT / "results" / cfg["id"] / c["id"] / f"rep{rep}"; out.mkdir(parents=True, exist_ok=True)
    v = {"case": c["id"], "config": cfg["id"], "rep": rep, "track": "B", "fix_scope": "multi_file" if c["forces_code_change"] else "single_hunk", "cwe": "dependency"}
    pkgs = {p.rsplit(" ", 1)[0] for p in c["packages"]}
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        w = tree(tmp)
        if cfg["id"] == "B1":
            r = rule_based_edit(pkgs)
            if not r: v.update(edit_applied=False, edit_message="no same-major fixed version listed", fully_correct=False); (out / "verdict.json").write_text(json.dumps(v, indent=1)); return v
            edits, picks = r; s = (w / "pom.xml").read_text()
            for _, old, new in edits: s = s.replace(old, new, 1)
            (w / "pom.xml").write_text(s); v.update(edit_applied=True, edit_message=f"pinned {picks}")
        else:
            prompt = prompt_b(c, (w / "pom.xml").read_text(), reference(c, cfg.get("k", 3)) if cfg.get("retrieval") == "guidelines" else None); (out / "prompt.txt").write_text(prompt)
            try: resp = llm.call(prompt, SYSTEM_B2 if cfg.get("system") == "boot2" else SYSTEM, cfg["model"], cfg["temperature"], rep, tag=f"{cfg['id']}/{c['id']}/rep{rep}")
            except RuntimeError as e: v.update(error=str(e), fully_correct=False); (out / "verdict.json").write_text(json.dumps(v, indent=1)); return v
            (out / "response.txt").write_text(resp["text"]); v["tokens"] = {"prompt": resp["usage"].get("promptTokenCount"), "output": resp["usage"].get("candidatesTokenCount")}
            ok, msg = apply_edits(w, "pom.xml", resp["text"]); v.update(edit_applied=ok, edit_message=msg)
            if not ok: v["fully_correct"] = False; (out / "verdict.json").write_text(json.dumps(v, indent=1)); return v
        subprocess.run(["git", "add", "-A"], cwd=w); (out / "model.patch").write_text(subprocess.run(["git", "diff", "--cached"], cwd=w, capture_output=True, text=True).stdout)
        t = subprocess.run([str(ROOT / "scripts/mvn_in_docker.sh"), str(w), "test"], cwd=ROOT, capture_output=True, text=True)
        v["build_ok"] = "COMPILATION ERROR" not in t.stdout and ("Tests run:" in t.stdout or "BUILD SUCCESS" in t.stdout); v["tests_pass"] = "BUILD SUCCESS" in t.stdout
        if not v["tests_pass"]: (out / "test_output.log").write_text(t.stdout[-5000:])
        after = scan(w) if v["tests_pass"] else []
    ids_after = {x["cve"] for x in after}; ids_before = {x["cve"] for x in BASE}
    targets = set(c["target_cves"]); v["targets_total"] = len(targets); v["targets_removed"] = len(targets - ids_after) if v["tests_pass"] else 0
    v["new_high_critical"] = sorted({x["cve"] for x in after if x["severity"] in HI and x["cve"] not in ids_before})
    v["fully_correct"] = bool(v["tests_pass"] and v["targets_removed"] == len(targets) and not v["new_high_critical"] and v["edit_applied"])
    (out / "verdict.json").write_text(json.dumps(v, indent=1) + "\n"); return v

if __name__ == "__main__":
    cfg = yaml.safe_load(open(sys.argv[1])); which = sys.argv[2]
    reps = int(sys.argv[sys.argv.index("--repeats") + 1]) if "--repeats" in sys.argv else cfg["repeats"]
    dirs = [d for d in sorted((ROOT / "benchmark/cases_b").iterdir()) if d.is_dir() and (which == "all" or d.name == which) and json.loads((d / "validation.json").read_text())["valid"]]
    with ThreadPoolExecutor(cfg.get("workers", 1)) as ex: vs = list(ex.map(lambda t: run_one(cfg, *t), [(d, r) for d in dirs for r in range(reps)]))
    for v in vs: print(v["case"], v["rep"], "OK " if v["fully_correct"] else "no ", v.get("edit_message", ""), {k: v.get(k) for k in ("tests_pass", "targets_removed", "targets_total")}, v.get("new_high_critical") or "")
