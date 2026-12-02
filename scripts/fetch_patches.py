"""Fetch the real fix commits (diffs) for Vul4J entries in our 8 CWE types, via the authenticated gh CLI.
Output: kb/sources/patches/<VUL-ID>.diff and kb/sources/patches/index.json. Idempotent."""
import csv, json, pathlib, re, subprocess
ROOT = pathlib.Path(__file__).resolve().parent.parent
D = ROOT / "kb/sources/patches"
WANT = {"CWE-89", "CWE-22", "CWE-79", "CWE-918", "CWE-502", "CWE-611", "CWE-352", "CWE-200"}
index = []
for r in csv.DictReader(open(D / "vul4j_dataset.csv")):
    if r["cwe_id"] not in WANT: continue
    m = re.search(r"github\.com/([^/]+)/([^/]+)/commit/([0-9a-f]{7,40})", r["human_patch"])
    if not m: print("skip (no commit url)", r["vul_id"]); continue
    out = D / f"{r['vul_id']}.diff"
    if not out.exists():
        p = subprocess.run(["gh", "api", "-H", "Accept: application/vnd.github.diff", f"repos/{m[1]}/{m[2]}/commits/{m[3]}"], capture_output=True, text=True)
        if p.returncode: print("FAILED", r["vul_id"], p.stderr[:100]); continue
        out.write_text(p.stdout)
    index.append({"id": r["vul_id"], "cwe": r["cwe_id"], "cve": r["cve_id"], "repo": f"{m[1]}/{m[2]}", "commit": m[3], "bytes": out.stat().st_size})
(D / "index.json").write_text(json.dumps(index, indent=1))
print(len(index), "diffs;", sum(1 for _ in D.glob("*.diff")), "files")
