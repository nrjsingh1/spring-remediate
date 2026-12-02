"""D0: static scanner only (Semgrep, pinned rules), scored against the case labels, on the vulnerable and the fixed version.
Usage: uv run python scripts/run_d0.py [case-id ...]   -> results/d0/<case>.json and results/d0/summary.md
A finding counts only if its rule maps to one of our 8 CWEs (configs/cwe_map_semgrep.json). Hit = same file and overlapping lines.
Everything else in scope is a false positive (the clean base app has 0 findings, so extra findings come from the injected code)."""
import json, os, pathlib, subprocess, sys, tempfile, yaml
from concurrent.futures import ThreadPoolExecutor
ROOT = pathlib.Path(__file__).resolve().parent.parent
MAP = json.loads((ROOT / "configs/cwe_map_semgrep.json").read_text())
COMMIT = {a["name"]: a["commit"] for a in yaml.safe_load((ROOT / "benchmark/base-apps.yaml").read_text())["apps"]}
OUT = ROOT / "results/d0"; OUT.mkdir(parents=True, exist_ok=True)

def sh(cmd, cwd, **kw): return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True, **kw)

def scan(tree, module):
    out = tree / "semgrep.json"
    sh(["scripts/run_semgrep.sh", str(tree / module), str(out)], ROOT)
    res = []
    for r in json.loads(out.read_text())["results"]:
        rule = r["check_id"].split(".")[-1]; cwes = MAP.get(rule, {}).get("in_scope", [])
        if cwes:
            res.append({"rule": rule, "cwe": cwes, "file": os.path.relpath(os.path.realpath(r["path"]), os.path.realpath(tree)),
                        "start": r["start"]["line"], "end": r["end"]["line"]})
    return res

def one(case_dir):
    c = yaml.safe_load((case_dir / "case.yaml").read_text()); lab = json.loads((case_dir / "labels.json").read_text())["vulnerabilities"]
    with tempfile.TemporaryDirectory() as t:
        trees = {}
        for ver, patches in (("vulnerable", ["vulnerable.patch"]), ("fixed", ["vulnerable.patch", "reference.patch"])):
            w = pathlib.Path(t) / ver; w.mkdir()
            subprocess.run(f"git -C '{ROOT}/benchmark/base-apps/{c['base_app']}' archive {COMMIT[c['base_app']]} | tar -x -C '{w}'", shell=True, check=True)
            sh(["git", "init", "-q"], w)
            for p in patches: sh(["git", "apply", str(case_dir / p)], w)
            trees[ver] = scan(w, c["module"])
    v, f = trees["vulnerable"], trees["fixed"]
    hits = [any(x["file"] == l["file"] and x["start"] <= l["end_line"] and x["end"] >= l["start_line"] for x in v) for l in lab]
    typed = [any(x["file"] == l["file"] and x["start"] <= l["end_line"] and x["end"] >= l["start_line"] and int(l["cwe"].split("-")[1]) in x["cwe"] for x in v) for l in lab]
    matched = [x for x in v if any(x["file"] == l["file"] and x["start"] <= l["end_line"] and x["end"] >= l["start_line"] for l in lab)]
    r = {"case": c["id"], "cwe": c["cwe"], "labels": len(lab), "found": sum(hits), "typed": sum(typed), "findings": len(v),
         "false_positives": len(v) - len(matched), "fixed_findings": len(f), "vulnerable": v, "fixed": f}
    (OUT / f"{c['id']}.json").write_text(json.dumps(r, indent=1) + "\n"); return r

if __name__ == "__main__":
    dirs = [d for d in sorted((ROOT / "benchmark/cases").iterdir()) if d.is_dir() and not sys.argv[1:] or d.name in sys.argv[1:]]
    with ThreadPoolExecutor(4) as ex: rs = list(ex.map(one, dirs))
    split = json.loads((ROOT / "benchmark/split.json").read_text()) if (ROOT / "benchmark/split.json").exists() else {}
    def table(rows, title):
        n = len(rows); tp = sum(r["found"] for r in rows); lab = sum(r["labels"] for r in rows); fp = sum(r["false_positives"] for r in rows); ff = sum(r["fixed_findings"] for r in rows)
        p = tp / (tp + fp) if tp + fp else 0; rc = tp / lab if lab else 0; f1 = 2 * p * rc / (p + rc) if p + rc else 0
        return f"| {title} | {n} | {lab} | {tp} | {fp} | {p:.2f} | {rc:.2f} | {f1:.2f} | {sum(r['typed'] for r in rows)} | {ff} |"
    L = ["# D0 (Semgrep only) on Track A", "", "| Group | Cases | Labels | Found | False pos. | Precision | Recall | F1 | Right CWE | Findings on fixed code |", "|---|---|---|---|---|---|---|---|---|---|"]
    L.append(table(rs, "all"))
    for cwe in sorted({r["cwe"] for r in rs}): L.append(table([r for r in rs if r["cwe"] == cwe], cwe))
    if split:
        L.append(table([r for r in rs if r["case"] in split["dev"]], "dev")); L.append(table([r for r in rs if r["case"] in split["heldout"]], "held-out"))
    (OUT / "summary.md").write_text("\n".join(L) + "\n"); print("\n".join(L))
