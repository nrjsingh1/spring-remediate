"""Independent SpotBugs + Find Security Bugs re-scan of repaired code (plan: docs/spotbugs_recheck_plan.md). No model calls.
Usage: uv run python -m pipeline.spotbugs_recheck [--limit N]   Output: results/spotbugs_recheck/ (scans, runs.json, summary.md)."""
import os, sys, json, glob, hashlib, pathlib, subprocess, tempfile, time, yaml
from concurrent.futures import ThreadPoolExecutor
os.environ.setdefault("SR_NO_API", "1")
from pipeline import repair

ROOT = pathlib.Path(__file__).resolve().parent.parent
V2 = ROOT / "results_v2"; OUT = ROOT / "results/spotbugs_recheck"; SCANS = OUT / "scans"; SCANS.mkdir(parents=True, exist_ok=True)
CFG = {l.split(":")[0]: l.split(":")[1].split("#")[0].strip() for l in (ROOT / "configs/spotbugs.yaml").read_text().splitlines() if ":" in l and not l.startswith("#")}
CWE_MAP = json.loads((ROOT / "configs/cwe_map_spotbugs.json").read_text())
HELD = json.loads((ROOT / "benchmark/split.json").read_text())["heldout"]
CONFIGS = ["B0", "R1", "R2", "R3", "R3F", "B0S", "R3S"]

def spotbugs(tree, module):
    subprocess.run(["scripts/fetch_findsecbugs.sh"], cwd=ROOT, capture_output=True)
    r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{tree}:/work", "-v", f"{ROOT}/tools/findsecbugs:/fsb:ro", "-v", "sr-m2-cache:/root/.m2",
                        "spring-remediate-java:17", "-o", "-q", "-pl", module, "-DskipTests", f"-Dspotbugs.pluginList=/fsb/findsecbugs-plugin-{CFG['findsecbugs_version']}.jar",
                        "compile", f"com.github.spotbugs:spotbugs-maven-plugin:{CFG['spotbugs_maven_plugin']}:spotbugs"], capture_output=True, text=True)
    xml = pathlib.Path(tree) / module / "target/spotbugsXml.xml"
    if not xml.exists(): return None, (r.stdout + r.stderr)[-1500:]
    import xml.etree.ElementTree as ET
    res = []
    for b in ET.parse(xml).getroot().findall("BugInstance"):
        if b.get("category") != "SECURITY": continue
        sl = b.find("SourceLine"); t = b.get("type"); m = CWE_MAP.get(t, {})
        res.append({"type": t, "cls": sl.get("classname"), "line": int(sl.get("start") or 0), "cwe": m.get("cwe"), "in_scope": bool(m.get("in_scope"))})
    return res, None

def scan_version(case, kind, reply=None, file_rel=None):
    """kind: vulnerable | reference | patch. Returns (key, findings)."""
    cdir = ROOT / "benchmark/cases" / case; c = yaml.safe_load((cdir / "case.yaml").read_text())
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        w = repair.build_tree(cdir, c, tmp)
        if kind == "reference": subprocess.run(["git", "apply", str(cdir / "reference.patch")], cwd=w, check=True)
        if kind == "patch":
            ok, msg = repair.apply_edits(w, file_rel, reply)
            if not ok: return None, {"error": "edit not applied: " + msg}
        subprocess.run(["git", "add", "-A"], cwd=w); diff = subprocess.run(["git", "diff", "--cached"], cwd=w, capture_output=True, text=True).stdout
        key = hashlib.sha256((case + kind + diff).encode()).hexdigest()[:16]
        f = SCANS / f"{case}_{kind}_{key}.json"
        if f.exists(): return key, json.loads(f.read_text())
        t0 = time.time(); res, err = spotbugs(w, c["module"])
        out = {"case": case, "kind": kind, "findings": res, "error": err, "seconds": round(time.time() - t0, 1)}
        f.write_text(json.dumps(out, indent=1)); return key, out

def reply_of(cfg, case, rep, v):
    d = ROOT / "results" / cfg / case / f"rep{rep}"
    if cfg == "R3F": return (d / f"response_try{len(v['attempts']) - 1}.txt").read_text()
    return (d / "response.txt").read_text()

def main(limit=None):
    t0 = time.time(); jobs = []
    for case in HELD:
        lab = json.loads((ROOT / "benchmark/cases" / case / "labels.json").read_text())["vulnerabilities"][0]
        jobs.append((case, "vulnerable", None, None, None)); jobs.append((case, "reference", None, None, None))
        for cfg in CONFIGS:
            for vp in sorted((V2 / cfg / case).glob("rep*/verdict.json")):
                v = json.loads(vp.read_text())
                if v["fully_correct"]: jobs.append((case, "patch", reply_of(cfg, case, v["rep"], v), lab["file"], (cfg, v["rep"])))
    if limit: jobs = jobs[:limit]
    print(len(jobs), "scan jobs (identical patches are scanned once)", flush=True)
    with ThreadPoolExecutor(3) as ex: results = list(ex.map(lambda j: (j, scan_version(j[0], j[1], j[2], j[3])), jobs))
    base = {j[0]: r[1] for j, r in results if j[1] == "vulnerable"}
    ident = lambda fs, scope: {(x["type"], x["cls"]) for x in (fs or []) if (x["in_scope"] or not scope)}
    runs = []
    for j, (key, out) in results:
        if j[1] == "vulnerable": continue
        b = base[j[0]]; err = out.get("error") or b.get("error")
        new_p = sorted(ident(out.get("findings"), True) - ident(b.get("findings"), True)) if not err else None
        new_a = sorted(ident(out.get("findings"), False) - ident(b.get("findings"), False)) if not err else None
        runs.append({"case": j[0], "kind": j[1], "config": j[4][0] if j[4] else None, "rep": j[4][1] if j[4] else None, "scan": key, "error": err, "new_primary": new_p, "new_security": new_a})
    (OUT / "runs.json").write_text(json.dumps(runs, indent=1) + "\n")
    print("done in", round(time.time() - t0), "s;", sum(1 for r in runs if r["error"]), "errors", flush=True)

if __name__ == "__main__":
    main(int(sys.argv[sys.argv.index("--limit") + 1]) if "--limit" in sys.argv else None)
