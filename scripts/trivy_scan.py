"""Build an app tree into its Spring Boot jar (online Maven, shared cache) and scan the jar with Trivy (rootfs mode looks inside the jar).
Usage: uv run python scripts/trivy_scan.py <app-dir> <out.json>   -> list of {pkg, version, cve, severity, fixed}
Trivy DB is cached in the docker volume sr-trivy-cache (first run downloads it)."""
import json, pathlib, shutil, subprocess, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parent.parent

def scan(tree):
    tree = pathlib.Path(tree)
    r = subprocess.run([str(ROOT / "scripts/mvn_in_docker.sh"), str(tree), "-DskipTests", "package"], cwd=ROOT, capture_output=True, text=True)
    jars = sorted((tree / "target").glob("*.jar"))
    if "BUILD SUCCESS" not in r.stdout or not jars: raise RuntimeError("build failed:\n" + "\n".join(r.stdout.splitlines()[-15:]))
    with tempfile.TemporaryDirectory() as t:
        shutil.copy(jars[0], t)
        out = subprocess.run(["docker", "run", "--rm", "-v", "sr-trivy-cache:/root/.cache/trivy", "-v", f"{t}:/scan:ro", "aquasec/trivy:latest",
                              "rootfs", "--scanners", "vuln", "--format", "json", "--quiet", "/scan"], capture_output=True, text=True, check=True).stdout
    rows = []
    for res in json.loads(out).get("Results", []):
        for v in res.get("Vulnerabilities") or []:
            rows.append({"pkg": v["PkgName"], "version": v["InstalledVersion"], "cve": v["VulnerabilityID"], "severity": v["Severity"], "fixed": v.get("FixedVersion", "")})
    return sorted(rows, key=lambda x: (x["pkg"], x["cve"]))

if __name__ == "__main__":
    rows = scan(sys.argv[1]); pathlib.Path(sys.argv[2]).write_text(json.dumps(rows, indent=1) + "\n")
    print(len(rows), "findings ->", sys.argv[2])
