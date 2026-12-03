"""LLM detection configs. D1: LLM only, file by file. D2: LLM + retrieved guidelines, file by file.
D3: Semgrep candidates confirmed or rejected by the LLM with CWE-filtered retrieval, plus a D2-style sweep of web-facing files
the scanner did not flag. Unit = the case's service module (src/main java, yml, properties), scanned in the vulnerable version
and in the fixed version (to count false alarms on fixed code).
Usage: uv run python -m pipeline.detect <config.yaml> <case-id|dev|heldout|all> [--repeats N]
Output: results/<config>/<case>/rep<k>/findings.json"""
import json, pathlib, re, subprocess, sys, tempfile, yaml
from concurrent.futures import ThreadPoolExecutor
from pipeline import llm, retrieve

ROOT = pathlib.Path(__file__).resolve().parent.parent
COMMIT = {a["name"]: a["commit"] for a in yaml.safe_load((ROOT / "benchmark/base-apps.yaml").read_text())["apps"]}
TARGET = {89, 22, 79, 918, 502, 611, 352, 200}
SYSTEM = "You are a security code auditor for Spring Boot 4 (Java 17) microservices. Report only real, exploitable weaknesses of the listed types. Do not report style or generic hardening issues."
TYPES = """- CWE-89 SQL injection (queries built from user input)
- CWE-22 path traversal (user input used in file paths)
- CWE-79 cross-site scripting (user or stored data placed in HTML without escaping)
- CWE-918 server-side request forgery (server fetches a user-controlled URL or host)
- CWE-502 unsafe deserialization (ObjectInputStream, YAML or similar on untrusted data)
- CWE-611 XML external entity processing (XML parsers with DTDs or external entities enabled)
- CWE-352 CSRF protection disabled or ineffective (Spring Security configuration)
- CWE-200 information exposure (for example Spring Boot actuator endpoints or details exposed in configuration)"""
FORMAT = 'Reply with a JSON array and nothing else. One object per vulnerability: {"line_start": int, "line_end": int, "cwe": "CWE-<n>", "method": "<enclosing method or setting name>", "reason": "<one sentence>"}. Reply [] if there is none.'
WEB = re.compile(r"@(Rest)?Controller|@RequestMapping|@GetMapping|@PostMapping|@EnableWebSecurity|SecurityFilterChain|@Configuration")

def sh(cmd, cwd): return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True)

def build_trees(case_dir, c, tmp):
    trees = {}
    for ver, patches in (("vulnerable", ["vulnerable.patch"]), ("fixed", ["vulnerable.patch", "reference.patch"])):
        w = pathlib.Path(tmp) / ver; w.mkdir()
        subprocess.run(f"git -C '{ROOT}/benchmark/base-apps/{c['base_app']}' archive {COMMIT[c['base_app']]} | tar -x -C '{w}'", shell=True, check=True)
        sh(["git", "init", "-q"], w)
        for p in patches: sh(["git", "apply", str(case_dir / p)], w)
        trees[ver] = w
    return trees

def list_files(tree, module):
    return sorted(p for p in (tree / module / "src/main").rglob("*") if p.is_file() and p.suffix in (".java", ".yml", ".yaml", ".properties"))

def numbered(text): return "\n".join(f"{i:4d} | {l}" for i, l in enumerate(text.splitlines(), 1))

def parse(text):
    try: data = json.loads(text)
    except ValueError:
        m = re.search(r"\[.*\]", text, re.S)
        try: data = json.loads(m.group(0)) if m else []
        except ValueError: data = []
    if isinstance(data, dict): data = data.get("findings", [data])
    out = []
    for d in data if isinstance(data, list) else []:
        try:
            n = re.search(r"\d+", str(d.get("cwe", ""))); n = int(n.group(0)) if n else None
            if n not in TARGET: continue
            s = int(d.get("line_start") or d.get("candidate_start") or 0); e = int(d.get("line_end") or s)
            out.append({"cwe": n, "start": s, "end": max(s, e), "method": str(d.get("method") or ""), "reason": str(d.get("reason") or "")[:200]})
        except (TypeError, ValueError, AttributeError): continue
    return out

class Meter:
    def __init__(self): self.calls = 0; self.cached = 0; self.pt = 0; self.ot = 0
    def add(self, r): self.calls += 1; self.cached += r["cached"]; self.pt += r["usage"].get("promptTokenCount") or 0; self.ot += r["usage"].get("candidatesTokenCount") or 0

def ask(cfg, rep, prompt, meter, tag):
    r = llm.call(prompt, SYSTEM, cfg["model"], cfg["temperature"], rep, tag=tag, json_mode=True); meter.add(r); return r["text"]

def audit(cfg, rep, rel, text, meter, material=None):
    ref = ""
    if material: ref = "\n\nReference material (may or may not apply to this file):\n\n" + "\n\n".join(f"[{i}] ({h['source']})\n{h['text']}" for i, h in enumerate(material, 1))
    prompt = f"Audit the file below for these weakness types only:\n{TYPES}\n\nFile: {rel}\n(line numbers and the | separator are not part of the file)\n\n{numbered(text)}{ref}\n\n{FORMAT}"
    return [{**f, "file": rel} for f in parse(ask(cfg, rep, prompt, meter, f"{cfg['id']}/{rel}"))]

def d2_material(text, k): return retrieve.retrieve(text[:2000], None, "guideline", k)

def confirm(cfg, rep, rel, text, cands, meter):
    lines = text.splitlines(); mats = []
    for cwe in sorted({x for c in cands for x in c["cwe"]}):
        snippet = "\n".join(lines[max(0, cands[0]["start"] - 3): cands[0]["end"] + 2])
        mats += retrieve.retrieve(f"CWE-{cwe} {snippet}", cwe, "guideline", cfg.get("k_confirm", 2))
    ref = "\n\n".join(f"[{i}] ({h['source']})\n{h['text']}" for i, h in enumerate(mats, 1))
    cl = "\n".join(f"{i}. rule {c['rule']}, lines {c['start']}-{c['end']}, CWE-{c['cwe'][0]}" for i, c in enumerate(cands, 1))
    prompt = (f"A static scanner flagged candidate locations in the file below. For each candidate decide whether it is a REAL vulnerability of that weakness type "
              f"(it is not real if the code validates, parameterizes, escapes or restricts the input).\n\nCandidates:\n{cl}\n\nFile: {rel}\n(line numbers and the | separator are not part of the file)\n\n{numbered(text)}\n\n"
              f"Reference material:\n\n{ref}\n\nReply with a JSON array and nothing else, one object per candidate: {{\"candidate\": int, \"real\": true|false, \"cwe\": \"CWE-<n>\", \"reason\": \"<one sentence>\"}}.")
    try: data = json.loads(ask(cfg, rep, prompt, meter, f"{cfg['id']}/confirm/{rel}"))
    except ValueError: data = []
    out = []
    for d in data if isinstance(data, list) else []:
        try:
            if d.get("real") is True and 1 <= int(d["candidate"]) <= len(cands):
                c = cands[int(d["candidate"]) - 1]; n = re.search(r"\d+", str(d.get("cwe", "")))
                out.append({"cwe": int(n.group(0)) if n else c["cwe"][0], "start": c["start"], "end": c["end"], "method": "", "reason": str(d.get("reason", ""))[:200], "file": rel})
        except (KeyError, TypeError, ValueError): continue
    return out

def scan_tree(cfg, rep, tree, module, scanner, meter):
    found = []
    flagged = {c["file"] for c in scanner}
    for f in list_files(tree, module):
        rel = str(f.relative_to(tree)); text = f.read_text(errors="replace")
        if cfg.get("kind", cfg["id"]) == "D1": found += audit(cfg, rep, rel, text, meter)
        elif cfg.get("kind", cfg["id"]) == "D2": found += audit(cfg, rep, rel, text, meter, d2_material(text, cfg.get("k", 4)))
        elif cfg.get("kind", cfg["id"]) == "D3":
            if rel in flagged: found += confirm(cfg, rep, rel, text, [c for c in scanner if c["file"] == rel], meter)
            elif f.suffix in (".yml", ".yaml", ".properties") or WEB.search(text): found += audit(cfg, rep, rel, text, meter, d2_material(text, cfg.get("k", 4)))
    return found

def run_one(cfg, case_dir, rep):
    c = yaml.safe_load((case_dir / "case.yaml").read_text()); out_dir = ROOT / "results" / cfg["id"] / c["id"] / f"rep{rep}"
    if (out_dir / "findings.json").exists(): return json.loads((out_dir / "findings.json").read_text())
    d0 = json.loads((ROOT / "results/d0" / f"{c['id']}.json").read_text()) if cfg.get("kind", cfg["id"]) == "D3" else {"vulnerable": [], "fixed": []}
    m = Meter()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        trees = build_trees(case_dir, c, tmp)
        res = {"case": c["id"], "config": cfg["id"], "rep": rep, "cwe": c["cwe"]}
        for ver in ("vulnerable", "fixed"): res[ver] = scan_tree(cfg, rep, trees[ver], c["module"], d0[ver], m)
    res["calls"] = m.calls; res["cached_calls"] = m.cached; res["prompt_tokens"] = m.pt; res["output_tokens"] = m.ot
    out_dir.mkdir(parents=True, exist_ok=True); (out_dir / "findings.json").write_text(json.dumps(res, indent=1) + "\n"); return res

if __name__ == "__main__":
    cfg = yaml.safe_load(open(sys.argv[1])); which = sys.argv[2]
    reps = int(sys.argv[sys.argv.index("--repeats") + 1]) if "--repeats" in sys.argv else cfg["repeats"]
    split = json.loads((ROOT / "benchmark/split.json").read_text()); ids = split["dev"] if which == "dev" else split["heldout"] if which == "heldout" else None
    dirs = [d for d in sorted((ROOT / "benchmark/cases").iterdir()) if d.is_dir() and ((ids is None and (which == "all" or d.name == which)) or (ids and d.name in ids))]
    with ThreadPoolExecutor(cfg.get("workers", 6)) as ex: rs = list(ex.map(lambda t: run_one(cfg, *t), [(d, r) for d in dirs for r in range(reps)]))
    print(len(rs), "runs;", sum(r["calls"] for r in rs), "calls,", sum(r["cached_calls"] for r in rs), "from cache;", sum(r["prompt_tokens"] for r in rs), "prompt tokens")
