> **HISTORICAL DRAFT (2026-12-03).** Superseded by `report/paper/report.tex` (PDF: `report/Research_Report_Neeraj_Singh.pdf`). Its numbers use the scoring before the CWE-22 case 04 test correction; do not cite them.

# Automated Vulnerability Remediation in Spring Boot Microservices Using Retrieval-Augmented Generation
Experiment report, Research Methods in Computing, Fall 2026. Neeraj Kumar Singh, Montclair State University. Code and benchmark: github.com/nrjsingh1/spring-remediate (private until grades).
Status: experiments complete 2026-12-03. Every number comes from `report/results_tables.md`, which `scripts/make_report_tables.py` generates from the stored run results. Nothing was edited by hand.

## 1. Summary
I built a benchmark of 40 injected code-level vulnerabilities (8 weakness types, one microservice app) and 10 vulnerable-dependency cases, and a pipeline that detects and repairs them with an LLM, with and without retrieval of secure-coding guidance and real fixes. Every repair is checked by running tests: the security test must pass and the functional tests must still pass.

- **RQ1, detection.** Semgrep alone finds 45% of the injected vulnerabilities (precision 1.00). An LLM reading each file finds 98% (D1) and the hybrid (D3) 96%; retrieval did not improve detection (D2 96%, D1 98%). The strong model found all 28 held-out cases (D3S, 1 repeat). Precision was 1.00 for every LLM configuration, but this is measured on a clean app with textbook injected patterns and should not be read as real-world precision.
- **RQ2, repair from the true location (28 held-out cases, 3 repeats).** Fully correct: no retrieval 0.74, guidelines 0.82, real patches 0.80, both 0.85. None of the pairwise differences is statistically significant (best: no retrieval vs both, diff 0.11, 95% CI [-0.26, +0.04], McNemar p = 0.375). The direction favours retrieval, but this study cannot show the effect.
- **RQ3, end to end (40 cases, 3 repeats).** Detect with D3 then repair with R3: 0.81 fixed end to end. Detect with Semgrep then repair without retrieval: 0.34. Detection is the bottleneck for the scanner pipeline. No false-alarm patch was produced, so the cost of acting on false alarms was not tested.
- **RQ4, feedback loop.** Giving the model the build or test error and up to 3 attempts (R3+F) raised the held-out rate to 0.95. This beats no retrieval (0.74, McNemar p = 0.031). Part of the gain is extra attempts: R3 with 3 independent tries (pass@3) reaches 0.89.
- **Model strength.** The strong model (gemini-3.1-pro-preview, 1 repeat) reached 0.93 with and without retrieval, against 0.74 and 0.85 for the cheap model. With the strong model retrieval made no difference at all.
- **Track B (dependency CVEs, 10 cases).** A rule-based version bump fixes 7 of 10 (0.70). An LLM editing `pom.xml` fixes 0.27 on average, mostly because it jumps the Spring Boot parent version and breaks the build. Adding retrieved Spring Boot and Maven documentation on managing dependency versions raises this to 0.50 (5 cases improve, none gets worse; McNemar p = 0.5), still below the rule-based tool.

Honest limits: one author, one app, injected cases, ceiling effects, small samples, and an oracle that changed once after the first development run (Section 6).

## 2. Research questions
RQ1 detection (scanner vs LLM vs LLM+retrieval vs hybrid). RQ2 repair from the true location (no retrieval vs guidelines vs patches vs both). RQ3 end to end (detect, then repair). RQ4 does a feedback loop help. RQ5 where and why do repairs and detections fail.

## 3. Benchmark
- Track A: 40 injected cases, 5 for each of 8 weakness types (CWE-89 SQL injection, 22 path traversal, 79 XSS, 918 SSRF, 502 deserialization, 611 XXE, 352 CSRF disabled, 200 actuator exposure), on petclinic-microservices (Boot 4.0.1, Java 17, pinned commit e8b747ab522721076cacb5cf688eb8a54ba8c5c9). Each case has a vulnerable patch, a reference patch, labels, a security test that fails on the vulnerable version and passes on the fixed one, and functional tests that pass on both. Cases are generated from spec files (`benchmark/specs/`) and validated by `scripts/check_case.sh`.
- Track B: 10 dependency cases on spring-petclinic (Boot 2.7.1, pinned 6f9dbf5a9edc). Scanner: Trivy on the built jar. A case is valid when its reference pom edit keeps the 41 tests passing, removes the targeted HIGH/CRITICAL CVEs and adds no new HIGH/CRITICAL CVE.
- Split: 12 development cases, 28 held-out cases, stratified by weakness type and frozen on 2026-12-02 (seed 20261202) before any tuning. Results below are held-out unless stated.
- Security tests assert the effect (no data leaked, no injection executed), not a status code. I changed this after the first development run (Section 6).
- Definitions. Correct detection: same file and overlapping lines, or same method. Fully correct repair: the patch applies and builds, the security test passes, and the functional tests pass. A scanner re-scan of the patched module is recorded but does not change this verdict.

## 4. Method
- Detection: D0 Semgrep only; D1 LLM only, per file; D2 LLM plus retrieved guidelines; D3 Semgrep candidates confirmed by the LLM with CWE-filtered retrieval, plus an LLM sweep of unflagged web-facing files.
- Repair: B0 no retrieval; R1 guidelines; R2 real fix diffs; R3 both; R3+F feedback loop (3 attempts, build and test output fed back). Track B: B1 rule-based bump (smallest fixed version in the same major line), BB0 LLM edit of `pom.xml`, BR1 the same with retrieved dependency guidance (top 3 chunks).
- Knowledge base: 499 chunks in ChromaDB (14 OWASP cheat sheets, MITRE CWE entries, Spring Security CSRF and Boot actuator docs, 26 real fixes from Vul4J). Hybrid retrieval: filter by weakness type, then similarity to the vulnerable code. No benchmark case is in the knowledge base. Track B has its own small collection of 41 chunks (Spring Boot 2.7.18 reference docs on build systems and customizing dependency versions, and the Apache Maven dependency-mechanism guide; `kb/ingest_b.py`). Sources and licenses are in `ATTRIBUTION.md`.
- Models: cheap `gemini-3.5-flash-lite` for all main runs, strong `gemini-3.1-pro-preview` for the held-out strong runs (D3S, B0S, R3S). Temperature 0.5; 3 repeats for the cheap model, 1 repeat for the strong model to save cost. All calls are cached and logged (`results/llm_log.jsonl`).
- Statistics: paired bootstrap 95% CI of the difference in per-case success rate (resampling cases) and exact McNemar test on per-case outcomes (success rate of at least 0.5). With 28 cases the tests have little power; I report the discordant counts as well.

## 5. Results

### 5.1 RQ1 Detection (all 40 cases; D3S on 28 held-out)
| Config | Precision | Recall | F1 | Findings on fixed code (per case) |
|---|---|---|---|---|
| D0 Semgrep | 1.00 | 0.45 | 0.62 | 0.23 |
| D1 LLM only | 1.00 | 0.98 | 0.99 | 0.04 |
| D2 LLM + retrieval | 1.00 | 0.96 | 0.98 | 0.07 |
| D3 hybrid | 1.00 | 0.96 | 0.98 | 0.05 |
| D3S hybrid, strong model | 1.00 | 1.00 | 1.00 | 0.14 |

Recall by weakness type (D0 / D1 / D2 / D3): CWE-22, 918 and 352 are invisible to Semgrep (0.00); CWE-200 is 0.40, CWE-79 0.40, CWE-502 0.80, CWE-89 and 611 1.00. The LLM configurations miss only CWE-352 (0.87 for D2, D3) and CWE-200 (0.80 for D2, D3). The strong model found them all. Retrieval did not help detection and the hybrid D3 used less than half of D2's prompt tokens (2.4M vs 6.4M), so the hybrid is the cheaper way to reach the same recall. Full per-split tables are in `results_tables.md`.

### 5.2 RQ2 Repair from the true location (28 held-out cases, 3 repeats)
| Config | Fully correct | pass@1 | pass@3 |
|---|---|---|---|
| B0 no retrieval | 0.74 | 0.75 | 0.75 |
| R1 guidelines | 0.82 | 0.82 | 0.86 |
| R2 real patches | 0.80 | 0.79 | 0.82 |
| R3 both | 0.85 | 0.86 | 0.89 |

Paired tests (held-out): B0 vs R1 diff -0.08, CI [-0.24, +0.07], p = 0.688. B0 vs R2 diff -0.06, CI [-0.18, +0.04], p = 0.500. B0 vs R3 diff -0.11, CI [-0.26, +0.04], p = 0.375. R1 vs R3 diff -0.02, p = 1.000. No difference is significant. On the development set (12 cases) B0 was 0.86, R1 0.94, R2 0.75, R3 0.92, with the same conclusion. Gains concentrate in CWE-502 (B0 0.33, R1 1.00 on held-out), where the model's default fix often breaks other behaviour, and CWE-352. R2 (real patches alone) was no better than no retrieval and worse on CWE-502.

### 5.3 RQ3 End to end (40 cases, 3 repeats)
| Pipeline | Detected | Fixed end to end | Fixed given detected |
|---|---|---|---|
| D3 then R3 | 0.96 | 0.81 | 0.84 |
| D0 then B0 | 0.45 | 0.34 | 0.76 |

A missed vulnerability counts as not fixed. The LLM pipeline fixes about 2.4 times as many vulnerabilities as the Semgrep pipeline. Neither pipeline produced a false-alarm finding, so patches for false alarms (and whether they break tests) were not exercised.

### 5.4 RQ4 Feedback loop (28 held-out cases, 3 repeats)
R3+F reaches 0.95 fully correct (pass@1 0.93). R3 vs R3+F: diff 0.11, CI [-0.21, -0.02], McNemar p = 0.250 (3 cases only R3+F fixes, none only R3). B0 vs R3+F: 0.74 vs 0.95, McNemar p = 0.031, all 6 discordant cases favour R3+F. R3+F had no build failures and no unapplied edits, which are the failure types the error feedback targets. Because R3+F gets three attempts, the fair comparison is R3 pass@3 (0.89).

### 5.5 Strong model (28 held-out cases, 1 repeat)
| Config | Fully correct |
|---|---|
| B0 cheap / B0S strong | 0.74 / 0.93 |
| R3 cheap / R3S strong | 0.85 / 0.93 |
| R3+F cheap | 0.95 |

B0 vs B0S: diff 0.19, CI [-0.33, -0.07], p = 0.062 (5 cases only the strong model fixes, none the other way). B0S and R3S are identical on every case. The cheap model with a feedback loop (0.95) matches the strong model without one (0.93). One repeat per case limits what can be said.

### 5.6 Track B (10 dependency cases)
| Case | B1 rule-based | BB0 LLM (mean of 3) | BR1 LLM + retrieval (mean of 3) | Main BR1 failure |
|---|---|---|---|---|
| snakeyaml | 1/1 | 0.67 | 1.00 | |
| jackson-databind | 0/1 | 0.00 | 0.00 | edit not applied, tests fail |
| h2 | 1/1 | 1.00 | 1.00 | |
| tomcat | 1/1 | 0.00 | 0.00 | build error |
| logback | 1/1 | 0.33 | 1.00 | |
| postgresql | 0/1 | 0.00 | 1.00 | |
| thymeleaf | 1/1 | 0.67 | 1.00 | |
| spring-framework | 1/1 | 0.00 | 0.00 | build error |
| spring-boot | 1/1 | 0.00 | 0.00 | build error |
| mysql-connector | 0/1 | 0.00 | 0.00 | build error |

B1 fixes 0.70, BB0 0.27, BR1 0.50. BB0 vs BR1: diff 0.23, CI [-0.47, -0.03], 2 cases only BR1 fixes and none only BB0, McNemar p = 0.500. B1 vs BR1: diff 0.20, CI [-0.20, +0.60], p = 0.625. B1 vs BB0: diff 0.43, CI [+0.17, +0.70], p = 0.125. B1's three failures are a jump that breaks the tests (jackson), a fixed version that carries a new HIGH CVE (postgresql), and no fixed version in the same major line (mysql-connector). The four BR1 cases that still fail (tomcat, spring-framework, spring-boot, mysql-connector) fail with the same build error as BB0: the model bumps the Spring Boot parent version (to 2.7.18 or 3.4.5) or renames the connector artifact, after which Maven reports a missing managed version for `mysql-connector-java`. I inspected these four BR1 patches and three BB0 patches. In tomcat the model did add the correct `tomcat.version` property, which the retrieved documentation describes, but also changed the parent. So retrieval taught the model the right mechanism in some cases but did not stop it from also making the unsafe change. The retrieval gain on Track B is on the cases where the model's first idea was already close (snakeyaml, logback, postgresql, thymeleaf); with only 10 cases it is suggestive, not significant. B1 is a stronger method than either LLM variant here, and BR1's gain over B1 on postgresql (3 of 3 vs a new HIGH CVE for B1) shows the LLM can choose a better version than the fixed rule.

### 5.7 RQ5 Failure analysis
Fully correct and failure categories per run (one category per failing run):

| Category | B0 | R1 | R2 | R3 | R3F | B0S | R3S |
|---|---|---|---|---|---|---|---|
| fully correct | 93 | 103 | 94 | 104 | 80 | 26 | 26 |
| vulnerability remains | 6 | 7 | 7 | 3 | 1 | 1 | 1 |
| removed but behaviour broken | 15 | 3 | 13 | 3 | 3 | 1 | 1 |
| does not compile | 5 | 7 | 6 | 5 | 0 | 0 | 0 |
| edit could not be applied | 1 | 0 | 0 | 5 | 0 | 0 | 0 |

(B0 to R3: all 40 cases, 3 repeats; R3F: held-out, 3 repeats; B0S and R3S: held-out, 1 repeat.) Without retrieval the dominant failure is a fix that removes the vulnerability but breaks behaviour (15 runs); guidelines (R1, 3 runs) and the combination (R3, 3 runs) mostly remove this. Real patches alone (R2) do not (13 runs). I did not test why; one possible reason is that the retrieved fixes come from other code bases. R3's five unapplied edits are in the category "format or match" (the model's SEARCH text did not match the file); I did not inspect each one. The cases that fail most often are CWE-918 case 04 (behaviour broken, 12 runs) and CWE-22 case 04 (vulnerability remains, 12 runs).

## 6. Threats to validity and limitations
- All Track A cases are injected variants written by one author on one app. The patterns are textbook, in an otherwise clean app, so detection is easy (D1 finds almost everything). External validity is limited.
- Ceiling effect: with the true location given, the cheap model without retrieval already fixes 74% on held-out and the strong model 93%. Differences are small and the tests have low power. A null result for retrieval here does not show that retrieval cannot help on harder or real code.
- Detection precision is measured on the injected module of a clean app and is not comparable to a scan of a real code base. Findings on fixed code are counted as false alarms. Because no false alarms occurred, the end-to-end study did not test the cost of patching false alarms.
- The oracle changed once after I saw the first development results: security tests now assert effects rather than status codes (15 tests rewritten), and the edit-matching harness was made tolerant of indentation. Both are disclosed in `benchmark/CASE_FORMAT.md`. The held-out split was frozen before this change but the held-out cases use the same final tests.
- The scanner re-check (new findings after the fix) is informational and was recorded for only part of the runs (the field was added after the first development runs; R3+F runs do not record it). Where recorded, 3 of the 93 fully correct B0 runs and 3 of 103 for R1 had a new finding.
- The real-fix knowledge base is thin: no real fix for CWE-89, one each for CWE-352 and CWE-200. R2 and R3 are therefore weaker tests of "real patches" for those types.
- Track B: none of the 10 cases forces a Java code change; every fix is a `pom.xml` edit, and Maven Central must be reachable during verification. Track B retrieval (BR1) uses general build documentation, not advisories or release notes, and only one configuration; there is no real-patch variant. I chose that knowledge base after seeing the BB0 failures (the parent-version problem), so BR1 is tuned to a known failure and is not a blind test.
- The strong model ran once per case and the cost cap, not a power calculation, set that size.
- LLM output varies and model versions change; all calls are cached, so the reported runs can be replayed, but a fresh run may differ.
- AI assistance: Claude Code wrote most of the harness and the benchmark cases under my direction. This report reports measured results only; the interpretation is mine. Disclose per the course policy.

## 7. Reproduce
`uv sync`; `scripts/fetch_base_apps.sh`; `kb/ingest.py`; `scripts/check_case.sh benchmark/cases/<id>`; `pipeline/repair.py`, `pipeline/detect.py`, `pipeline/endtoend.py`, `pipeline/repair_b.py`; `scripts/make_report_tables.py`. Details in README.md. Model calls are cached in `results/llm_cache/` (not in git; delete to force fresh calls).
