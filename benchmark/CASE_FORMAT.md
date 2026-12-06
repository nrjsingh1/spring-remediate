# Case format (frozen 2026-12-02, segment 5)

One case = one folder `benchmark/cases/<id>/`. Id pattern: `<track>-cwe<N>-<app>-<nn>`, e.g. `A-cwe89-petclinic-ms-01`.
Every case is a small patch over a pinned base app (`benchmark/base-apps.yaml`). The harness needs no special cases.

## Files
| File | Purpose | Shown to the model? |
|---|---|---|
| `case.yaml` | Metadata (fields below) | CWE only (B0 prompt); never the locations in RQ1 |
| `vulnerable.patch` | base app -> vulnerable version (`git apply`) | no (it is the app source) |
| `reference.patch` | vulnerable version -> correct fix | **never** |
| `labels.json` | Detection ground truth | **never** |
| `tests/` | Security test + extra functional tests. Mirrors the module layout (`tests/src/test/java/...`); `check_case.sh` copies it into the module folder | no |

## case.yaml fields
```yaml
id: A-cwe89-petclinic-ms-01
track: A                 # A = code-level CWE, B = vulnerable dependency
cwe: CWE-89              # one of the 8 in scope (Track A); Track B uses the CVE below
weakness: SQL injection
base_app: petclinic-ms   # name in base-apps.yaml
source: injected         # injected | intentionally_vulnerable | real_fix
module: spring-petclinic-customers-service   # Maven module to build and test
description: one sentence, what is wrong and where
locations:               # in the VULNERABLE version
  - file: spring-petclinic-customers-service/src/main/java/.../Foo.java
    start_line: 40
    end_line: 44
    method: findByName
security_test:
  class: org.springframework....FooSecurityTest
  file: tests/FooSecurityTest.java
functional_tests:        # test classes that must keep passing
  - org.springframework....FooTest
fix_scope: single_hunk   # single_hunk | single_file | multi_file
# Track B only:
dependency: {group: ..., artifact: ..., vulnerable_version: ..., fixed_version: ..., cve: CVE-...}
forces_code_change: false
```
The dev/held-out split is NOT in case.yaml; it lives in `benchmark/split.json` (frozen before tuning).

## labels.json
```json
{ "case_id": "A-cwe89-petclinic-ms-01",
  "vulnerabilities": [
    {"cwe": "CWE-89", "file": "<path>", "start_line": 40, "end_line": 44, "method": "findByName"} ],
  "fixed_version_expected": [] }
```
Lines refer to the vulnerable version. In the fixed version (vulnerable.patch + reference.patch) nothing should be flagged at these locations; those fixed files are the negatives for false-alarm counts. A case may label several vulnerabilities (intentionally vulnerable apps). Unlabeled findings go to `benchmark/adjudication_log.csv`.

## Definitions (also in research_plan.md section 5)
- **Correct detection:** a finding with the same file as a label AND (its line range overlaps the labeled range OR its method equals the labeled method). Type accuracy additionally needs the same CWE. Each label matches at most once; extra findings are false positives unless adjudicated as real.
- **Vulnerability removed:** the security test passes AND the scanner no longer flags the labeled location.
- **No new vulnerabilities:** no new in-scope finding (against the clean-app baseline in `results/baseline/`) in files the patch changed.
- **Fully correct repair:** removed + no new + build passes + all `functional_tests` pass. Patches that edit test files or delete the feature fail the functional check.
- **Validity of a case:** security test FAILS on the vulnerable version and PASSES on the reference-fixed version; functional tests pass on both. `scripts/validate_case.py` checks the static part (fields, files, patches apply); `scripts/check_case.sh <case-dir>` checks the test part (about 25 s per case): the security test must fail as a real test failure (a build error does not count), and the build needs a git commit in the work copy (git-commit-id plugin). Boot 4 note: use `org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc` in tests.

## Notes added 2026-12-02 (segment 12)
- **Security tests assert the effect, not a status code.** Path traversal and SSRF: no secret/upstream data in the response (an exception or any rejection counts as safe). SQL injection: no other record leaked (ORDER BY case: no server error). The first version demanded 4xx/400 and wrongly failed secure fixes that threw an exception or fell back to a default column. Changed after the first B0 dev run (tests only; patches unchanged); the oracle change applies to dev and held-out cases alike and is disclosed here. CSRF (403 without token) and actuator (4xx on sensitive endpoints) keep status checks because the status is the defence itself.
- **Scanner check for "no new vulnerabilities" is not implemented yet.** Fully correct = patch applies + build + security test + functional tests. Semgrep still flags 9 of the 40 reference fixes, so a "scanner no longer flags the location" rule would mark correct fixes as failures; the planned check is "no new in-scope finding compared with the vulnerable version".
- Edit matching in `pipeline/repair.py` ignores per-line leading whitespace (models shift indentation) and the replacement is re-indented; the matched block must still be unique.


## Notes added 2026-12-05 (after an audit of the report)
- **Duplicate alerts.** The scoring code treats alerts that hit the same label as one detection of that vulnerability (deduplication by underlying vulnerability, not by file); an alert is a false positive only if it hits no label. The wording above ("each label matches at most once; extra findings are false positives") describes a stricter policy, which is reported as a sensitivity result (`results/precision_policies.md`). The primary policy was fixed before computing either score.
- **Corrected test.** The security test of `A-cwe22-petclinic-ms-04` originally called the endpoint without catching the exception that a patch raises when it rejects the traversal request, so a patch that blocked the attack was scored as failing. It now catches the exception and asserts that the file outside the permitted directory does not exist (generator: `benchmark/specs/cwe22.py`). The vulnerable version still fails it with an assertion failure and the reference fix passes every test (`results_rescore/validation/`). The 20 affected outcomes were rescored (`results_rescore/comparison.md`); original results are unchanged.
- **SSRF tests** assert that the response does not contain the upstream marker. They do not count requests, so they cannot exclude blind SSRF or side effects of the request.
- **Track B** has no exploit tests. A case is checked with the dependency scanner and the application's existing tests; its target CVEs are those the reference edit removes, and five cases leave other HIGH/CRITICAL CVEs of the same packages in place.
- **Feedback attempts** (R3+F) show the model build or test output, although the tests are not shown in the first prompt.
