"""Generate and validate Track B cases. Usage: uv run python scripts/gen_cases_b.py [case-id ...]
For each spec: apply the reference pom edit to a copy of the base app, run the app's tests (online Maven), scan the jar with Trivy,
compare with the baseline scan. Writes benchmark/cases_b/<id>/{case.yaml,reference.patch,labels.json,validation.json}."""
import importlib.util, json, pathlib, subprocess, sys, tempfile, yaml
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
from trivy_scan import scan
APP = {a["name"]: a for a in yaml.safe_load((ROOT / "benchmark/base-apps.yaml").read_text())["apps"]}["petclinic-boot2"]
BASE_SCAN = ROOT / "results/baseline/petclinic-boot2.trivy.json"
HI = ("HIGH", "CRITICAL")

def sh(cmd, cwd): return subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True).stdout
def tree(tmp):
    w = pathlib.Path(tmp) / "app"; w.mkdir()
    subprocess.run(f"git -C '{ROOT}/benchmark/base-apps/petclinic-boot2' archive {APP['commit']} | tar -x -C '{w}'", shell=True, check=True)
    sh(["git", "init", "-q"], w); sh(["git", "add", "-A"], w); sh(["git", "-c", "user.email=sr@local", "-c", "user.name=sr", "commit", "-qm", "base"], w); return w

def baseline():
    if not BASE_SCAN.exists():
        with tempfile.TemporaryDirectory() as t:
            rows = scan(tree(t)); BASE_SCAN.parent.mkdir(parents=True, exist_ok=True); BASE_SCAN.write_text(json.dumps(rows, indent=1) + "\n")
    return json.loads(BASE_SCAN.read_text())

def gen(spec, base):
    with tempfile.TemporaryDirectory() as t:
        w = tree(t)
        for path, old, new in spec["edits"]:
            s = (w / path).read_text(); assert s.count(old) == 1, f"{spec['id']}: anchor not unique: {old[:50]!r}"; (w / path).write_text(s.replace(old, new))
        sh(["git", "add", "-A"], w); patch = sh(["git", "diff", "--cached"], w)
        r = subprocess.run([str(ROOT / "scripts/mvn_in_docker.sh"), str(w), "test"], cwd=ROOT, capture_output=True, text=True)
        tests_ok = "BUILD SUCCESS" in r.stdout; import re; m = re.findall(r"Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: (\d+)\n", r.stdout)
        after = scan(w) if tests_ok else []
    pk = set(spec["pkgs"]); b_ids = {(x["cve"]) for x in base}; a_ids = {x["cve"] for x in after}
    targets = sorted({x["cve"] for x in base if x["pkg"] in pk and x["severity"] in HI and x["cve"] not in a_ids})
    still = sorted({x["cve"] for x in base if x["pkg"] in pk and x["severity"] in HI and x["cve"] in a_ids})
    new_hi = sorted({x["cve"] for x in after if x["severity"] in HI and x["cve"] not in b_ids})
    inst = sorted({(x["pkg"], x["version"]) for x in base if x["pkg"] in pk})
    valid = tests_ok and len(targets) > 0 and not new_hi
    d = ROOT / "benchmark/cases_b" / spec["id"]; d.mkdir(parents=True, exist_ok=True)
    (d / "reference.patch").write_text(patch)
    hints = sorted({f"{x['pkg']} {x['version']}: {x['cve']} ({x['severity']}) fixed in {x['fixed'] or 'no fixed version listed'}" for x in base if x["pkg"] in pk and x["severity"] in HI})
    (d / "case.yaml").write_text(yaml.safe_dump({"id": spec["id"], "track": "B", "base_app": "petclinic-boot2", "packages": [f"{p} {v}" for p, v in inst], "module": ".",
        "target_cves": targets, "forces_code_change": any(p != "pom.xml" for p, _, _ in spec["edits"]), "note": spec["note"], "scanner_findings": hints,
        "build_cmd": "mvn test (online Maven; dependencies come from Maven Central)"}, sort_keys=False, width=200))
    (d / "labels.json").write_text(json.dumps({"case_id": spec["id"], "packages": [f"{p}@{v}" for p, v in inst], "cves": targets}, indent=1) + "\n")
    (d / "validation.json").write_text(json.dumps({"tests_pass": tests_ok, "test_summary": m[-1] if m else None, "targets_removed": len(targets), "targets_still_present": still, "new_high_critical": new_hi, "valid": valid}, indent=1) + "\n")
    print(f"{spec['id']}: {'VALID' if valid else 'INVALID'}  tests={'ok' if tests_ok else 'FAIL'}  targets removed={len(targets)} still={len(still)} new HIGH/CRIT={len(new_hi)}", flush=True)

if __name__ == "__main__":
    s = importlib.util.spec_from_file_location("trackb", ROOT / "benchmark/specs/trackb.py"); m = importlib.util.module_from_spec(s); s.loader.exec_module(m)
    base = baseline(); print("baseline:", len(base), "findings,", sum(x["severity"] in HI for x in base), "HIGH/CRITICAL", flush=True)
    for sp in m.SPECS:
        if len(sys.argv) < 2 or sp["id"] in sys.argv[1:]: gen(sp, base)
