# Automated Vulnerability Remediation in Spring Boot Microservices Using Retrieval-Augmented Generation
Experiment report, Research Methods in Computing, Fall 2026. Code and benchmark: github.com/nrjsingh1/spring-remediate (private until grades).
Status: skeleton written 2026-12-02. Every number must come from `report/results_tables.md` (generated). [FILL IN] marks what is still missing.

## 1. Summary
[FILL IN after the held-out runs: one paragraph, answers to RQ1 to RQ5 with the numbers and the honest limits.]

## 2. Research questions
RQ1 detection (scanner vs LLM vs LLM+retrieval vs hybrid). RQ2 repair from the true location (no retrieval vs guidelines vs patches vs both). RQ3 end to end (detect, then repair). RQ4 feedback loop (optional). RQ5 failure analysis.

## 3. Benchmark
- Track A: 40 injected cases, 5 for each of 8 weakness types (CWE-89, 22, 79, 918, 502, 611, 352, 200), on the petclinic-microservices app (Boot 4.0.1, Java 17, pinned commit e8b747ab522721076cacb5cf688eb8a54ba8c5c9). Each case: vulnerable patch, reference patch, labels, a security test that fails before and passes after the fix, functional tests. Generated from spec files (`benchmark/specs/`), validated by `scripts/check_case.sh`.
- Track B: 10 dependency cases on spring-petclinic (Boot 2.7.1, pinned 6f9dbf5a9edc). Scanner: Trivy on the built jar. A case is valid when its reference pom edit keeps the 41 tests passing, removes the targeted HIGH/CRITICAL CVEs and adds no new HIGH/CRITICAL CVE.
- Split: 12 dev, 28 held-out, stratified by weakness type, frozen 2026-12-02 (seed 20261202) before any tuning.
- Security tests assert the effect (no data leaked, no injection executed), not a status code (changed after the first dev run; disclosed in `benchmark/CASE_FORMAT.md`).

## 4. Method
- Detection: D0 Semgrep only; D1 LLM only; D2 LLM + retrieved guidelines; D3 Semgrep candidates confirmed by the LLM with CWE-filtered retrieval + LLM sweep of unflagged web-facing files. Hit = same file and overlapping lines or same method.
- Repair: B0 no retrieval; R1 guidelines; R2 real fix diffs; R3 both; R3+F feedback loop (3 attempts). Track B: B1 rule-based bump, B0 LLM.
- Knowledge base: 499 chunks in ChromaDB (14 OWASP cheat sheets, MITRE CWE entries, Spring Security CSRF and Boot actuator docs, 26 real fixes from Vul4J). Hybrid retrieval: CWE filter, then similarity to the vulnerable code. No benchmark case is in the knowledge base. See `ATTRIBUTION.md`.
- Model: Gemini [model ids and dates from `configs/models.yaml` and the call log]; temperature 0.5; 3 repeats; all calls logged.
- Statistics: paired bootstrap 95% CI and exact McNemar test on per-case outcomes.

## 5. Results
[Paste from report/results_tables.md: RQ1 detection table, RQ2 repair tables and paired tests, RQ3 end to end, RQ4 R3+F, Track B, RQ5 failure categories.]

## 6. Threats to validity and limitations
- All Track A cases are injected variants written by one author on one app; textbook patterns in an otherwise clean app (D1 finds almost everything). External validity is limited.
- Ceiling effect: B0 already fixes most dev cases when given the location; small differences, low power.
- Detection precision is measured on the injected module of a clean app and is not comparable to a scan of a real code base. Findings on fixed code are counted as false alarms.
- Oracle changed once after seeing dev results (security tests assert effects, not status codes); harness fairness fixes (indentation-tolerant edit matching).
- Real-fix knowledge base is thin for CWE-89 (none), CWE-352 and CWE-200 (one each).
- Track B: none of the 10 cases forces a Java code change; fixes are pom.xml edits; Maven Central is reachable during verification.
- LLM output varies; free-tier limits shaped the run schedule; model versions may change.
- AI assistance: Claude Code wrote most of the harness and cases under the author's direction; disclose per the course policy.

## 7. Reproduce
`uv sync`; `scripts/fetch_base_apps.sh`; `kb/ingest.py`; `scripts/check_case.sh benchmark/cases/<id>`; `pipeline/repair.py`, `pipeline/detect.py`, `pipeline/endtoend.py`, `pipeline/repair_b.py`; `scripts/make_report_tables.py`. Details in README.md.
