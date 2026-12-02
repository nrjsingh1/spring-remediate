"""Static check of a benchmark case: fields, files, patches apply. Usage: uv run python scripts/validate_case.py <case-dir>..."""
import json, subprocess, sys, tempfile, pathlib, yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CWES = {"CWE-89", "CWE-22", "CWE-79", "CWE-918", "CWE-502", "CWE-611", "CWE-352", "CWE-200", "CWE-916", "CWE-798"}
REQ = ["id", "track", "base_app", "source", "module", "description", "locations", "security_test", "functional_tests", "fix_scope"]

def run(cmd, cwd):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)

def validate(case_dir):
    d = pathlib.Path(case_dir); errs = []
    try:
        c = yaml.safe_load((d / "case.yaml").read_text())
    except Exception as e:
        return [f"case.yaml unreadable: {e}"]
    for k in REQ:
        if k not in c: errs.append(f"missing field {k}")
    if errs: return errs
    if c["id"] != d.name: errs.append("id does not match folder name")
    if c["track"] not in ("A", "B"): errs.append("track must be A or B")
    if c["track"] == "A" and c.get("cwe") not in CWES: errs.append(f"cwe not in scope: {c.get('cwe')}")
    if c["track"] == "B" and not all(k in c.get("dependency", {}) for k in ("group", "artifact", "vulnerable_version", "fixed_version", "cve")):
        errs.append("track B needs dependency{group,artifact,vulnerable_version,fixed_version,cve}")
    if c["source"] not in ("injected", "intentionally_vulnerable", "real_fix"): errs.append("bad source")
    if c["fix_scope"] not in ("single_hunk", "single_file", "multi_file"): errs.append("bad fix_scope")
    for f in ("vulnerable.patch", "reference.patch", "labels.json"):
        if not (d / f).exists(): errs.append(f"missing {f}")
    if not (d / "tests").is_dir(): errs.append("missing tests/")
    if errs: return errs
    labels = json.loads((d / "labels.json").read_text())
    if labels.get("case_id") != c["id"]: errs.append("labels.json case_id mismatch")
    if not labels.get("vulnerabilities"): errs.append("labels.json has no vulnerabilities")
    for v in labels.get("vulnerabilities", []):
        for k in ("cwe", "file", "start_line", "end_line", "method"):
            if k not in v: errs.append(f"label missing {k}")
    apps = {a["name"]: a for a in yaml.safe_load((ROOT / "benchmark/base-apps.yaml").read_text())["apps"]}
    if c["base_app"] not in apps: return errs + ["unknown base_app"]
    src = ROOT / "benchmark/base-apps" / c["base_app"]
    with tempfile.TemporaryDirectory() as t:
        tar = subprocess.run(f"git -C '{src}' archive {apps[c['base_app']]['commit']} | tar -x -C '{t}'", shell=True, capture_output=True, text=True)
        if tar.returncode: return errs + [f"cannot export base app: {tar.stderr.strip()}"]
        r = run(["git", "apply", "--check", str((d / "vulnerable.patch").resolve())], t)
        if r.returncode: return errs + [f"vulnerable.patch does not apply to base: {r.stderr.strip()}"]
        run(["git", "apply", str((d / "vulnerable.patch").resolve())], t)
        for v in labels["vulnerabilities"]:
            if not (pathlib.Path(t) / v["file"]).exists(): errs.append(f"labeled file missing in vulnerable version: {v['file']}")
        r = run(["git", "apply", "--check", str((d / "reference.patch").resolve())], t)
        if r.returncode: errs.append(f"reference.patch does not apply to vulnerable version: {r.stderr.strip()}")
    return errs

if __name__ == "__main__":
    bad = 0
    for p in sys.argv[1:]:
        e = validate(p)
        print(("OK   " if not e else "FAIL ") + p)
        for x in e: print("   -", x)
        bad += bool(e)
    sys.exit(1 if bad else 0)
