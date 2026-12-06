"""Build an app tree into its Spring Boot jar (online Maven, shared cache) and scan the jar with Trivy (rootfs mode looks inside the jar).
Usage: uv run python scripts/trivy_scan.py <app-dir> <out.json>   -> list of {pkg, version, cve, severity, fixed}
Trivy DB is cached in the docker volume sr-trivy-cache (first run downloads it)."""
import json, pathlib, shutil, subprocess, sys, tempfile
ROOT = pathlib.Path(__file__).resolve().parent.parent
# Scanner image pinned by digest on 2026-12-05 (this is what "aquasec/trivy:latest" resolved to, Trivy 0.77.0, image created 2026-12-01). The vulnerability
# database in the sr-trivy-cache volume is NOT pinned: it is updated by Trivy, so scores from different days can differ. scanner_state() records what a run used.
TRIVY_IMAGE = "aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"

def scanner_state():
    """Image digest, Trivy version and vulnerability-database metadata (UpdatedAt, DownloadedAt) at this moment."""
    meta = subprocess.run(["docker", "run", "--rm", "--entrypoint", "cat", "-v", "sr-trivy-cache:/root/.cache/trivy", TRIVY_IMAGE, "/root/.cache/trivy/db/metadata.json"],
                          capture_output=True, text=True).stdout
    ver = subprocess.run(["docker", "run", "--rm", TRIVY_IMAGE, "--version"], capture_output=True, text=True).stdout.splitlines()[:1]
    return {"image": TRIVY_IMAGE, "version": ver[0] if ver else None, "db": json.loads(meta) if meta.strip() else None}

def scan(tree):
    tree = pathlib.Path(tree)
    r = subprocess.run([str(ROOT / "scripts/mvn_in_docker.sh"), str(tree), "-DskipTests", "package"], cwd=ROOT, capture_output=True, text=True)
    jars = sorted((tree / "target").glob("*.jar"))
    if "BUILD SUCCESS" not in r.stdout or not jars: raise RuntimeError("build failed:\n" + "\n".join(r.stdout.splitlines()[-15:]))
    with tempfile.TemporaryDirectory() as t:
        shutil.copy(jars[0], t)
        out = subprocess.run(["docker", "run", "--rm", "-v", "sr-trivy-cache:/root/.cache/trivy", "-v", f"{t}:/scan:ro", TRIVY_IMAGE,
                              "rootfs", "--scanners", "vuln", "--format", "json", "--quiet", "/scan"], capture_output=True, text=True, check=True).stdout
    rows = []
    for res in json.loads(out).get("Results", []):
        for v in res.get("Vulnerabilities") or []:
            rows.append({"pkg": v["PkgName"], "version": v["InstalledVersion"], "cve": v["VulnerabilityID"], "severity": v["Severity"], "fixed": v.get("FixedVersion", "")})
    return sorted(rows, key=lambda x: (x["pkg"], x["cve"]))

if __name__ == "__main__":
    rows = scan(sys.argv[1]); pathlib.Path(sys.argv[2]).write_text(json.dumps(rows, indent=1) + "\n")
    pathlib.Path(sys.argv[2] + ".scanner.json").write_text(json.dumps(scanner_state(), indent=1) + "\n")   # sidecar: what scanned this
    print(len(rows), "findings ->", sys.argv[2])
