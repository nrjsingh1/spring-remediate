"""Generate benchmark cases from spec files. Usage: uv run python scripts/gen_cases.py benchmark/specs/<name>.py [case-id ...]
A spec module defines SPECS: list of dicts (see benchmark/specs/cwe89.py). The generator edits a clean copy of the
pinned base app, writes vulnerable.patch and reference.patch (git diff), labels, case.yaml and tests/. Patches are the
only source of truth for the code; run scripts/check_case.sh on each case afterwards."""
import importlib.util, json, pathlib, subprocess, sys, tempfile, yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent

def sh(cmd, cwd, **kw):
    return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True, **kw).stdout

def apply_edits(work, edits):
    for path, old, new in edits:
        p = work / path
        if old == "":                       # create a new file
            p.parent.mkdir(parents=True, exist_ok=True); p.write_text(new); continue
        s = p.read_text()
        assert s.count(old) == 1, f"{path}: anchor must occur exactly once: {old[:60]!r}"
        p.write_text(s.replace(old, new))

def line_range(text, start_snip, end_snip):
    lines = text.splitlines()
    a = next(i for i, l in enumerate(lines, 1) if start_snip in l)
    b = next(i for i, l in enumerate(lines, 1) if i >= a and end_snip in l)
    return a, b

def generate(spec):
    apps = {a["name"]: a for a in yaml.safe_load((ROOT / "benchmark/base-apps.yaml").read_text())["apps"]}
    app = apps[spec.get("base_app", "petclinic-ms")]
    case = ROOT / "benchmark/cases" / spec["id"]
    with tempfile.TemporaryDirectory() as t:
        w = pathlib.Path(t)
        subprocess.run(f"git -C '{ROOT}/benchmark/base-apps/{app['name']}' archive {app['commit']} | tar -x -C '{w}'", shell=True, check=True)
        sh(["git", "init", "-q"], w); sh(["git", "add", "-A"], w)
        sh(["git", "-c", "user.email=sr@local", "-c", "user.name=sr", "commit", "-qm", "base"], w)
        apply_edits(w, spec["vuln_edits"])
        sh(["git", "add", "-A"], w)
        vuln_patch = sh(["git", "diff", "--cached"], w)
        sh(["git", "-c", "user.email=sr@local", "-c", "user.name=sr", "commit", "-qm", "vuln"], w)
        lab = spec["label"]
        a, b = line_range((w / lab["file"]).read_text(), lab["start"], lab["end"])
        apply_edits(w, spec["fix_edits"])
        sh(["git", "add", "-A"], w)
        ref_patch = sh(["git", "diff", "--cached"], w)
    (case / "tests").mkdir(parents=True, exist_ok=True)
    (case / "vulnerable.patch").write_text(vuln_patch); (case / "reference.patch").write_text(ref_patch)
    for rel, content in spec["tests"].items():
        p = case / "tests" / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(content)
    sec_cls, sec_rel = spec["security_test"]
    meta = {"id": spec["id"], "track": "A", "cwe": spec["cwe"], "weakness": spec["weakness"], "base_app": app["name"],
            "source": "injected", "module": spec["module"], "description": spec["description"],
            "locations": [{"file": lab["file"], "start_line": a, "end_line": b, "method": lab["method"]}],
            "security_test": {"class": sec_cls, "file": "tests/" + sec_rel},
            "functional_tests": spec["functional_tests"], "fix_scope": spec["fix_scope"]}
    (case / "case.yaml").write_text(yaml.safe_dump(meta, sort_keys=False, width=200))
    (case / "labels.json").write_text(json.dumps({"case_id": spec["id"], "vulnerabilities": [
        {"cwe": spec["cwe"], "file": lab["file"], "start_line": a, "end_line": b, "method": lab["method"]}],
        "fixed_version_expected": []}, indent=2) + "\n")
    print(f"generated {spec['id']}  label lines {a}-{b}")

if __name__ == "__main__":
    s = importlib.util.spec_from_file_location("specmod", sys.argv[1]); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    only = set(sys.argv[2:])
    for sp in m.SPECS:
        if not only or sp["id"] in only: generate(sp)
